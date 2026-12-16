// SPDX-License-Identifier: AGPL-3.0-only
//! Monotonic time for durations and deadlines: the [`MonotonicClock`] port and its platform adapter
//! [`SuspendCountingClock`] (the reasons and the sources: ADR 0004 section 4).
//!
//! [`SuspendCountingClock`] reads, per target:
//! - **Linux and Android**: `CLOCK_BOOTTIME`, through `rustix`.
//! - **macOS, iOS and the other Apple targets**: `CLOCK_MONOTONIC`, through `rustix`.
//! - **Windows**: `std::time::Instant`, which is `QueryPerformanceCounter` there.
//! - **The browser (`wasm32`)**: the larger of the `performance.now()` time and the `Date.now()`
//!   wall time since the clock started.
//!
//! Every other target fails to compile: a clock that silently stops during a suspend must not ship.
//! Two rules hold on every target:
//! - the reported time never decreases (a high-water mark);
//! - a reading that cannot be taken fails closed: every read reports [`UNREADABLE_READING_STEP`]
//!   more than the read before, so every deadline open at that point ends at the next read.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

mod source;
#[cfg(test)]
mod tests;

/// The seal of [`MonotonicClock`]: the module is
/// private, so no crate outside this one can name `Sealed`, and a `MonotonicClock`
/// impl outside it fails with E0277 (the supertrait is missing) whatever the
/// spelling: a `use` rename, a nested path, a `macro_rules!` or a procedural
/// macro, because the compiler checks the impl after expansion.
mod sealed {
    /// Implemented for [`super::SuspendCountingClock`] and, under `cfg(test)` or
    /// the `test-support` feature, for `ManualMonotonicClock`. Nothing
    /// else implements it: there is no blanket impl and none for `Arc`, `Box` or
    /// `&T`, so a wrapper around a real clock is not a clock either.
    pub trait Sealed {}
}

/// A monotonic time source: the Argon2 duration of the raise policy (ADR
/// 0002 section 2.5: "the monotonic time of the Argon2 call just performed")
/// and the deadlines of device linking (ADR 0025 sections 2.8.4 and 2.8.5,
/// values LV10 and LV12).
///
/// The trait is sealed: the only product implementation is
/// [`SuspendCountingClock`], and the only other one is the test double
/// `ManualMonotonicClock`, which exists under `cfg(test)` or the
/// `test-support` feature and never in a product build. A deadline must never
/// be measured on a clock that stops while the device is suspended, and the
/// compiler refuses a clock written anywhere else. A target that needs
/// another source adds it to this crate; a host cannot pass its own clock (ADR
/// 0004 section 4).
pub trait MonotonicClock: Send + Sync + sealed::Sealed {
    /// Time since an arbitrary fixed origin; never decreases.
    fn now(&self) -> Duration;
}

/// How much further each read reports once a reading could not be taken.
///
/// One day is longer than every duration measured on a [`MonotonicClock`]
/// (LV10 is 10 minutes and LV12 12 minutes, ADR 0025 section 7; the Argon2
/// unlock budget is seconds), so a deadline that is open at a failed reading
/// is over at the next read. Readings are kept in microseconds in a `u64`, so
/// the report saturates only after about 213 million failed reads.
pub const UNREADABLE_READING_STEP: Duration = Duration::from_hours(24);

/// The production [`MonotonicClock`]: the time since the origin of this
/// process's clock ([`Self::process`]), including the time the device was
/// suspended (module documentation for the source of each target).
///
/// There is one origin per process: a deadline taken on one reader is always
/// read on a clock with the same origin, never on one that started later and
/// reports less time (ADR 0004 section 4). Not a secret; it holds two readings
/// and a counter.
#[derive(Debug)]
pub struct SuspendCountingClock {
    elapsed: ElapsedClock<source::PlatformSource>,
}

impl SuspendCountingClock {
    /// The clock of this process: every call returns the same clock, whose
    /// origin is the first call.
    #[must_use]
    pub fn process() -> Arc<Self> {
        static PROCESS_CLOCK: OnceLock<Arc<SuspendCountingClock>> = OnceLock::new();
        Arc::clone(PROCESS_CLOCK.get_or_init(|| Arc::new(Self::start())))
    }

    /// A clock whose origin is this call; private, so the one origin of the
    /// process is the one [`Self::process`] takes.
    fn start() -> Self {
        Self {
            elapsed: ElapsedClock::start(source::PlatformSource),
        }
    }
}

impl sealed::Sealed for SuspendCountingClock {}

impl MonotonicClock for SuspendCountingClock {
    fn now(&self) -> Duration {
        self.elapsed.now()
    }
}

/// The deterministic [`MonotonicClock`] of tests: it shows the time a test sets and
/// moves only when a test says so ([`Self::advance`]) or by a fixed step per read
/// ([`Self::stepping`]).
///
/// It takes no closure and no time source, so it cannot be built into a clock
/// that wraps a real one. It exists only under `cfg(test)` or the `test-support`
/// feature, which other crates enable in their `[dev-dependencies]` only (rule
/// `platform-test-support`); a product artifact carries no `ManualMonotonicClock`
/// symbol (`tools/dev/product-artifact-check.sh`). Clones share one time, so a
/// test keeps a handle, gives a clone to the code under test and advances the
/// handle. Not a secret.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone)]
pub struct ManualMonotonicClock {
    /// The time shown, in nanoseconds, shared by every clone.
    nanos: std::sync::Arc<AtomicU64>,
    /// How far each read moves the time after it returns, in nanoseconds.
    step_nanos: u64,
}

#[cfg(any(test, feature = "test-support"))]
impl ManualMonotonicClock {
    /// A clock that shows zero at every read until [`Self::advance`] moves it.
    #[must_use]
    pub fn stopped() -> Self {
        Self::stepping(Duration::ZERO)
    }

    /// A clock whose first read shows zero and whose every read moves it by
    /// `step` afterwards: the n-th read (from zero) shows `n * step`.
    #[must_use]
    pub fn stepping(step: Duration) -> Self {
        Self {
            nanos: std::sync::Arc::new(AtomicU64::new(0)),
            step_nanos: Self::saturating_nanos(step),
        }
    }

    /// Moves the time of this clock, and of every clone of it, forward by `by`.
    /// The time saturates at `u64::MAX` nanoseconds (about 584 years) and never
    /// decreases.
    pub fn advance(&self, by: Duration) {
        let by = Self::saturating_nanos(by);
        self.nanos
            .update(Ordering::SeqCst, Ordering::SeqCst, |shown| {
                shown.saturating_add(by)
            });
    }

    /// Whole nanoseconds of `duration`, `u64::MAX` beyond that.
    fn saturating_nanos(duration: Duration) -> u64 {
        u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl sealed::Sealed for ManualMonotonicClock {}

#[cfg(any(test, feature = "test-support"))]
impl MonotonicClock for ManualMonotonicClock {
    fn now(&self) -> Duration {
        let step = self.step_nanos;
        // `update` returns the value before the update: the read shows it, and
        // the update moves the stored time by one step for the next read.
        let shown = self
            .nanos
            .update(Ordering::SeqCst, Ordering::SeqCst, |shown| {
                shown.saturating_add(step)
            });
        Duration::from_nanos(shown)
    }
}

/// One reading of the sources of a clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Reading {
    /// Suspend-counting time since an arbitrary origin, or `None` when it
    /// could not be read.
    monotonic: Option<Duration>,
    /// Wall time since the Unix epoch: read on the web only, `None` on every
    /// other target and when it could not be read.
    wall: Option<Duration>,
}

impl Reading {
    /// A reading of a native target, which has no wall bound.
    #[cfg_attr(
        all(target_arch = "wasm32", not(test)),
        expect(dead_code, reason = "native targets and tests only")
    )]
    const fn native(monotonic: Option<Duration>) -> Self {
        Self {
            monotonic,
            wall: None,
        }
    }
}

/// Where readings come from: the operating system in production, a scripted
/// sequence in the tests.
trait TimeSource: Send + Sync {
    /// One fresh reading.
    fn read(&self) -> Reading;
}

/// The rules of the module documentation over any [`TimeSource`].
#[derive(Debug)]
struct ElapsedClock<S> {
    source: S,
    origin: Reading,
    /// The highest time reported so far, in microseconds.
    reported_micros: AtomicU64,
    /// Set by the first reading that could not be taken; never cleared.
    failed: AtomicBool,
}

impl<S: TimeSource> ElapsedClock<S> {
    /// Takes the origin reading.
    fn start(source: S) -> Self {
        let origin = source.read();
        Self {
            source,
            origin,
            reported_micros: AtomicU64::new(0),
            failed: AtomicBool::new(false),
        }
    }

    /// The time since the origin, raised to the high-water mark, or one
    /// [`UNREADABLE_READING_STEP`] past the last report once a reading failed.
    fn now(&self) -> Duration {
        let measured = measured_since(self.origin, self.source.read());
        if measured.is_none() {
            self.failed.store(true, Ordering::SeqCst);
        }
        let failed = self.failed.load(Ordering::SeqCst);
        let next = |reported| next_report(reported, measured, failed);
        // `update` returns the value before the update; the stored one is
        // `next` of it.
        let previous = self
            .reported_micros
            .update(Ordering::SeqCst, Ordering::SeqCst, next);
        Duration::from_micros(next(previous))
    }
}

/// The time from `origin` to `now`: the larger of the monotonic time and, on
/// the web, the wall time, or `None` when a monotonic reading is missing. A
/// wall clock set back gives a wall time of zero, so the monotonic time alone
/// counts and the deadline is never extended.
fn measured_since(origin: Reading, now: Reading) -> Option<Duration> {
    let monotonic = now.monotonic?.saturating_sub(origin.monotonic?);
    let wall = match (origin.wall, now.wall) {
        (Some(start), Some(current)) => current.saturating_sub(start),
        _ => Duration::ZERO,
    };
    Some(monotonic.max(wall))
}

/// The report that follows `reported` (microseconds): the high-water mark of
/// the measured time, or one [`UNREADABLE_READING_STEP`] more once any
/// reading failed. Saturates at `u64::MAX` instead of wrapping.
fn next_report(reported: u64, measured: Option<Duration>, failed: bool) -> u64 {
    match measured {
        Some(elapsed) if !failed => reported.max(saturating_micros(elapsed)),
        _ => reported.saturating_add(saturating_micros(UNREADABLE_READING_STEP)),
    }
}

/// Whole microseconds of `duration`, `u64::MAX` beyond that (about 584,000
/// years).
fn saturating_micros(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}
