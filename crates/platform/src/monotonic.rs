// SPDX-License-Identifier: AGPL-3.0-only
//! Monotonic time for durations and deadlines: the [`MonotonicClock`] port and
//! its platform adapter [`SuspendCountingClock`] (card PS-233).
//!
//! [`MonotonicClock`] moved here from `pigeon-crypto`, which re-exports it as
//! `pigeon_crypto::local_protection::MonotonicClock`, the same way as
//! [`crate::clock::Clock`] (ADR 0004 section 4): the adapter needs platform
//! `cfg`, which only this crate may have, and it must implement the port.
//!
//! A deadline measured on a clock that stops while the machine sleeps
//! outlives the suspend: a laptop closed for an hour with a pending linking
//! (ADR 0025 section 2.8.4, value LV10) or with a new device waiting for its
//! device list (section 2.8.5, value LV12, "measured on a monotonic clock that
//! counts the time the device is suspended") would wake up still inside its
//! window. `std::time::Instant` is such a clock on Linux, Android, macOS and
//! iOS (`CLOCK_MONOTONIC` and `CLOCK_UPTIME_RAW`). [`SuspendCountingClock`]
//! reads, per target:
//!
//! - **Linux and Android**: `CLOCK_BOOTTIME`, "identical to `CLOCK_MONOTONIC`,
//!   except that it also includes any time that the system is suspended"
//!   (`clock_gettime(2)`), through `rustix`.
//! - **macOS, iOS and the other Apple targets**: `CLOCK_MONOTONIC`, which on
//!   Apple "will continue to increment while the system is asleep" (Apple
//!   `Libc`, `clock_gettime(3)`). `Libc` computes it as the calendar time minus
//!   the boot time, and the kernel moves the boot time by the same amount when
//!   the calendar is set (`xnu`, `clock_set_calendar_microtime`), so setting
//!   the device clock does not move it. `mach_continuous_time` also counts
//!   sleep, but only through an `unsafe` foreign call, which this crate forbids
//!   (`unsafe_code = "forbid"` in the root `Cargo.toml`); `rustix` reads
//!   `CLOCK_MONOTONIC` safely. Apple's `CLOCK_UPTIME_RAW`, the one `std` uses,
//!   "does not increment while the system is asleep".
//! - **Windows**: `std::time::Instant`, which is `QueryPerformanceCounter`
//!   there. Microsoft documents that it returns "the total number of ticks
//!   that have occurred since the Windows operating system was started,
//!   including the time when the machine was in a sleep state such as standby,
//!   hibernate, or connected standby" ("Acquiring high-resolution time
//!   stamps"). `QueryInterruptTime` counts sleep too, but only through an
//!   `unsafe` foreign call.
//! - **The browser (`wasm32`)**: no browser API promises to count a suspend
//!   (the High Resolution Time specification leaves it open and engines
//!   differ), so a reading is the larger of the `performance.now()` time and
//!   the `Date.now()` wall time since the clock started. A deadline therefore
//!   ends at the first of the monotonic deadline and a wall-clock deadline
//!   taken at start: a wall clock moved forward can only end it earlier, and
//!   one moved back never extends it, because the monotonic part still counts.
//!
//! Every other target fails to compile: a clock that silently stops during a
//! suspend must not ship.
//!
//! Two rules hold on every target, whatever the source does:
//!
//! - the reported time never decreases (a high-water mark), so a wall clock
//!   that jumps forward and then back on the web cannot reopen a deadline it
//!   already ended;
//! - a reading that cannot be taken (on the web: no `performance` object)
//!   fails closed. From then on every read reports
//!   [`UNREADABLE_READING_STEP`] more than the read before, so every deadline
//!   open at that point ends at the next read instead of waiting on a clock
//!   that does not run.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

mod source;
#[cfg(test)]
mod tests;

/// A monotonic time source: the Argon2 duration of the raise policy (ADR
/// 0002 section 2.5: "the monotonic time of the Argon2 call just performed")
/// and the deadlines of device linking (ADR 0025 sections 2.8.4 and 2.8.5,
/// values LV10 and LV12).
///
/// The production implementation is [`SuspendCountingClock`]; a deadline must
/// never be measured on a clock that stops while the device is suspended.
pub trait MonotonicClock: Send + Sync {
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

/// The production [`MonotonicClock`]: the time since [`Self::start`],
/// including the time the device was suspended (module documentation for
/// the source of each target).
///
/// Not a secret; it holds two readings and a counter.
#[derive(Debug)]
pub struct SuspendCountingClock {
    elapsed: ElapsedClock<source::PlatformSource>,
}

impl SuspendCountingClock {
    /// A clock whose origin is this call.
    #[must_use]
    pub fn start() -> Self {
        Self {
            elapsed: ElapsedClock::start(source::PlatformSource),
        }
    }
}

impl MonotonicClock for SuspendCountingClock {
    fn now(&self) -> Duration {
        self.elapsed.now()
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
        target_arch = "wasm32",
        expect(dead_code, reason = "native targets only")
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
