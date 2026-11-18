// SPDX-License-Identifier: AGPL-3.0-only
//! The wall clock: the [`Clock`] port and its platform adapter (ADR 0004 section 4).
//!
//! [`Clock`] moved here from `pigeon-crypto`, which re-exports it as
//! `pigeon_crypto::clock::Clock`, so every crate takes the time from the same
//! injected trait. [`SystemClock`] is the adapter that reads the real time:
//!
//! - native targets call `std::time::SystemTime::now`, the single allowed call
//!   site (`crates/platform/clippy.toml` forbids every other one in this crate);
//! - `wasm32` (the browser) reads JavaScript `Date.now()`, because
//!   `SystemTime::now` panics on `wasm32-unknown-unknown` (spike S1,
//!   `internal/spikes/S1-libsignal-wasm.md`).
//!
//! `FixedClock` and `ManualClock` are the deterministic test doubles: the first
//! never moves, the second moves only when the test says so. They only exist
//! under `cfg(test)` or the `test-support` feature, which other crates enable
//! in their `[dev-dependencies]` only, so they never ship in a product build.

use std::time::SystemTime;

/// A source of the current wall-clock time.
///
/// Implementations must be cheap and must not block. A test supplies a fixed
/// value; the app supplies the platform clock.
pub trait Clock: Send + Sync {
    /// The current time.
    fn now(&self) -> SystemTime;
}

/// The device's real wall clock, on every supported target.
///
/// It holds no state, so it is free to copy and share. The time it reports can
/// jump backwards or forwards when the user or the network changes the device
/// clock; callers that need a monotonic duration must not use it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SystemTime {
        read_system_time()
    }
}

/// Reads the operating-system clock (every target except `wasm32`).
#[cfg(not(target_arch = "wasm32"))]
fn read_system_time() -> SystemTime {
    // The `expect` sits on this one statement, not on the function: the keylint suppression-site rule
    // pins the statement (owner, node kind and digest, PS-833).
    #[expect(
        clippy::disallowed_methods,
        reason = "the single allowed SystemTime::now call site (ADR 0004 section 4); \
                  `expect` also proves clippy.toml still forbids every other one"
    )]
    let now = SystemTime::now();
    now
}

/// Reads the browser clock: `SystemTime::now` panics on `wasm32-unknown-unknown`.
#[cfg(target_arch = "wasm32")]
fn read_system_time() -> SystemTime {
    browser_time::from_epoch_millis(js_sys::Date::now())
}

/// Conversion of a JavaScript time value to a [`SystemTime`].
///
/// It is compiled natively under `cfg(test)` too, so its edge cases are tested
/// on the host and not only in a browser.
#[cfg(any(test, target_arch = "wasm32"))]
mod browser_time {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    /// The largest time value ECMAScript represents, in milliseconds from the
    /// epoch (ECMA-262, abstract operation `TimeClip`). It is below 2^53, so
    /// every integral value up to it is exact in an `f64`.
    const MAX_TIME_VALUE_MILLIS: f64 = 8.64e15;

    /// Converts `Date.now()` (milliseconds since the Unix epoch) to a
    /// [`SystemTime`], dropping any fraction of a millisecond.
    ///
    /// `Date.now()` always returns an integral value in range, so the fallback
    /// is never taken in a browser. A value before the epoch, `NaN` or one past
    /// [`MAX_TIME_VALUE_MILLIS`] gives [`UNIX_EPOCH`]: [`super::Clock::now`]
    /// cannot fail (ADR 0004 keeps its signature) and the epoch is the earliest
    /// instant `SystemTime` can hold on `wasm32-unknown-unknown`.
    pub(super) fn from_epoch_millis(millis: f64) -> SystemTime {
        if !(0.0..=MAX_TIME_VALUE_MILLIS).contains(&millis) {
            return UNIX_EPOCH;
        }
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "the range check above keeps the value in 0..=8.64e15, exact in both types"
        )]
        let whole_millis = millis.trunc() as u64;
        UNIX_EPOCH
            .checked_add(Duration::from_millis(whole_millis))
            .unwrap_or(UNIX_EPOCH)
    }
}

/// A clock that always reports the same instant: the deterministic test double.
///
/// Available under `cfg(test)` in this crate and, for other crates' tests,
/// through the `test-support` feature (enable it in `[dev-dependencies]` only).
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedClock {
    instant: SystemTime,
}

#[cfg(any(test, feature = "test-support"))]
impl FixedClock {
    /// A clock that reports `instant` on every call.
    #[must_use]
    pub const fn at(instant: SystemTime) -> Self {
        Self { instant }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        self.instant
    }
}

/// A clock the test moves by hand: the test double for code whose behaviour
/// depends on time passing (expiry, freshness windows, a clock set back).
///
/// Clones share one time: moving any clone moves all of them, so a test can
/// keep one handle and give another to the code under test. It is `Send +
/// Sync` (the time lives in an `Arc<Mutex<_>>`), as [`Clock`] requires.
///
/// The time can go before [`std::time::UNIX_EPOCH`] on targets whose
/// `SystemTime` represents it (every native one); a move past what
/// `SystemTime` can hold panics, because a test that asks for it is wrong and
/// silently saturating would make it pass for the wrong reason.
///
/// Available under `cfg(test)` in this crate and, for other crates' tests,
/// through the `test-support` feature (enable it in `[dev-dependencies]` only).
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone)]
pub struct ManualClock {
    instant: std::sync::Arc<std::sync::Mutex<SystemTime>>,
}

#[cfg(any(test, feature = "test-support"))]
impl ManualClock {
    /// A clock that shows `instant` until the test moves it.
    #[must_use]
    pub fn at(instant: SystemTime) -> Self {
        Self {
            instant: std::sync::Arc::new(std::sync::Mutex::new(instant)),
        }
    }

    /// A [`WallClock`] that shares the time of this clock: moving this clock
    /// moves it. The only way to make a `WallClock` of another source than the
    /// real one, and so only for tests (see the type documentation of
    /// [`WallClock`]).
    #[must_use]
    pub fn wall_clock(&self) -> WallClock {
        WallClock {
            shared: Some(std::sync::Arc::new(self.clone())),
        }
    }

    /// A clock that shows `secs` seconds after the Unix epoch.
    ///
    /// # Panics
    ///
    /// If `SystemTime` cannot represent that instant on this target.
    #[must_use]
    pub fn at_unix_secs(secs: u64) -> Self {
        let Some(instant) = std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(secs))
        else {
            panic!("ManualClock::at_unix_secs({secs}): SystemTime cannot hold that instant");
        };
        Self::at(instant)
    }

    /// Moves the clock (and every clone of it) forward by `by`.
    ///
    /// # Panics
    ///
    /// If the new time is past what `SystemTime` can hold; the clock is left
    /// unchanged.
    pub fn advance(&self, by: std::time::Duration) {
        self.shift(|now| now.checked_add(by), "advance", by);
    }

    /// Moves the clock (and every clone of it) back by `by`, as when a device
    /// clock is set back.
    ///
    /// # Panics
    ///
    /// If the new time is before what `SystemTime` can hold; the clock is left
    /// unchanged.
    pub fn set_back(&self, by: std::time::Duration) {
        self.shift(|now| now.checked_sub(by), "set_back", by);
    }

    /// Replaces the time with `step(now)`, or panics, without writing, when
    /// `step` reports an overflow.
    fn shift(
        &self,
        step: impl FnOnce(SystemTime) -> Option<SystemTime>,
        operation: &str,
        by: std::time::Duration,
    ) {
        let mut instant = self.lock();
        let Some(moved) = step(*instant) else {
            // Release the lock first so the panic does not poison it.
            drop(instant);
            panic!("ManualClock::{operation}({by:?}): SystemTime cannot hold the new instant");
        };
        *instant = moved;
    }

    /// Locks the time, recovering it from a poisoned lock.
    ///
    /// Recovering hides nothing: the guarded value is a `Copy` `SystemTime`
    /// written in one assignment, so a panic elsewhere can never leave it
    /// half-updated, and that panic has already failed its own test. Refusing
    /// the lock would only turn one failure into a cascade of unrelated ones.
    fn lock(&self) -> std::sync::MutexGuard<'_, SystemTime> {
        self.instant
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Clock for ManualClock {
    fn now(&self) -> SystemTime {
        *self.lock()
    }
}

/// The wall clock a profile keeps for its whole life (ADR 0021 section 2.6,
/// "When the rotation runs": the deadline of a rotation is a wall-clock time
/// that must survive a restart).
///
/// It is the real clock in every build: [`WallClock::system`] is the only
/// constructor. The one other source, a `ManualClock`, is made by
/// `ManualClock::wall_clock`, an item that exists only under `cfg(test)` or the
/// `test-support` feature (a whole gated item, so `tools/dev/product-artifact-check.sh`
/// reads it), and there is no public constructor from an arbitrary clock. A
/// product build can therefore name no other value than [`WallClock::system`]:
/// there is no environment variable, flag or setting that selects a clock, as
/// for the Argon2id test cost (ADR 0002 section 2.3, amendment 2026-11-10). The
/// `platform-test-support` guard of `tools/guards` refuses that feature under
/// `[dependencies]` and in every forward of it.
#[derive(Clone)]
pub struct WallClock {
    /// The clock a test shared in; `None` is the real clock of the device.
    shared: Option<std::sync::Arc<dyn Clock>>,
}

impl std::fmt::Debug for WallClock {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WallClock")
            .field("system", &self.shared.is_none())
            .finish()
    }
}

impl WallClock {
    /// The real wall clock of the device ([`SystemClock`]).
    #[must_use]
    pub const fn system() -> Self {
        Self { shared: None }
    }
}

impl Clock for WallClock {
    fn now(&self) -> SystemTime {
        match &self.shared {
            None => SystemClock.now(),
            Some(clock) => clock.now(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant, UNIX_EPOCH};

    use super::*;

    #[test]
    fn the_system_clock_advances() {
        let clock = SystemClock;
        let first = clock.now();
        // Wait for a visible tick without sleeping: the loop ends as soon as the
        // wall clock has moved, and the monotonic deadline turns a frozen clock
        // into a failure instead of a hang.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if clock.now() > first {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the system clock did not advance in 5 s"
            );
        }
    }

    #[test]
    fn the_system_clock_reports_a_time_after_the_epoch() {
        assert!(SystemClock.now() > UNIX_EPOCH);
    }

    #[test]
    fn the_system_clock_is_usable_as_a_shared_trait_object() {
        let shared: std::sync::Arc<dyn Clock> = std::sync::Arc::new(SystemClock);
        assert!(shared.now() > UNIX_EPOCH);
    }

    #[test]
    fn a_fixed_clock_reports_the_same_instant_on_every_call() {
        let instant = UNIX_EPOCH + Duration::from_millis(1_700_000_000_123);
        let clock = FixedClock::at(instant);
        assert_eq!(clock.now(), instant);
        assert_eq!(clock.now(), instant);
        assert_eq!(FixedClock::at(instant).now(), clock.now());
    }

    const START_SECS: u64 = 1_800_000_000;

    fn start() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(START_SECS)
    }

    #[test]
    fn a_manual_clock_reports_its_start_until_it_is_moved() {
        let clock = ManualClock::at_unix_secs(START_SECS);
        assert_eq!(clock.now(), start());
        assert_eq!(clock.now(), start());
        assert_eq!(ManualClock::at(start()).now(), start());
    }

    #[test]
    fn advance_moves_a_manual_clock_forward() {
        let clock = ManualClock::at(start());
        clock.advance(Duration::from_millis(1_500));
        assert_eq!(clock.now(), start() + Duration::from_millis(1_500));
        clock.advance(Duration::ZERO);
        assert_eq!(clock.now(), start() + Duration::from_millis(1_500));
    }

    #[test]
    fn set_back_moves_a_manual_clock_back() {
        let clock = ManualClock::at(start());
        clock.set_back(Duration::from_secs(5));
        assert_eq!(clock.now(), start() - Duration::from_secs(5));
    }

    #[test]
    fn set_back_can_move_a_manual_clock_before_the_epoch_on_native_targets() {
        let clock = ManualClock::at_unix_secs(1);
        clock.set_back(Duration::from_secs(5));
        assert_eq!(
            UNIX_EPOCH.duration_since(clock.now()).ok(),
            Some(Duration::from_secs(4))
        );
    }

    #[test]
    fn clones_of_a_manual_clock_share_one_time() {
        let clock = ManualClock::at(start());
        let clone = clock.clone();
        clock.advance(Duration::from_secs(10));
        assert_eq!(clone.now(), start() + Duration::from_secs(10));
        clone.set_back(Duration::from_secs(3));
        assert_eq!(clock.now(), start() + Duration::from_secs(7));
    }

    #[test]
    fn a_manual_clock_moved_on_another_thread_is_seen_here() {
        let clock = ManualClock::at(start());
        let shared: std::sync::Arc<dyn Clock> = std::sync::Arc::new(clock.clone());
        std::thread::spawn(move || clock.advance(Duration::from_secs(1)))
            .join()
            .expect("the advancing thread finished");
        assert_eq!(shared.now(), start() + Duration::from_secs(1));
    }

    #[test]
    #[should_panic(expected = "ManualClock::advance")]
    fn advancing_a_manual_clock_past_what_system_time_holds_panics() {
        ManualClock::at(start()).advance(Duration::MAX);
    }

    #[test]
    #[should_panic(expected = "ManualClock::set_back")]
    fn setting_a_manual_clock_back_past_what_system_time_holds_panics() {
        ManualClock::at(start()).set_back(Duration::MAX);
    }

    #[test]
    fn a_manual_clock_is_unchanged_and_usable_after_an_overflowing_move() {
        let clock = ManualClock::at(start());
        let mover = clock.clone();
        let outcome = std::thread::spawn(move || mover.advance(Duration::MAX)).join();
        assert!(outcome.is_err(), "the overflowing advance must panic");
        assert_eq!(clock.now(), start());
        clock.advance(Duration::from_secs(1));
        assert_eq!(clock.now(), start() + Duration::from_secs(1));
    }

    #[test]
    fn a_manual_clock_still_reads_after_a_panic_while_its_lock_is_held() {
        let clock = ManualClock::at(start());
        let holder = clock.clone();
        let outcome = std::thread::spawn(move || {
            let _guard = holder.lock();
            panic!("a test panicking while it holds the clock lock");
        })
        .join();
        assert!(outcome.is_err());
        assert!(clock.instant.is_poisoned(), "control: the lock is poisoned");
        assert_eq!(clock.now(), start());
    }

    #[test]
    fn a_browser_time_value_keeps_its_milliseconds() {
        let time = browser_time::from_epoch_millis(1_700_000_000_123.0);
        assert_eq!(time, UNIX_EPOCH + Duration::from_millis(1_700_000_000_123));
    }

    #[test]
    fn a_browser_time_value_drops_the_fraction_of_a_millisecond() {
        let time = browser_time::from_epoch_millis(1_700_000_000_123.9);
        assert_eq!(time, UNIX_EPOCH + Duration::from_millis(1_700_000_000_123));
    }

    #[test]
    fn the_largest_browser_time_value_is_converted_exactly() {
        let time = browser_time::from_epoch_millis(8.64e15);
        let since_epoch = time.duration_since(UNIX_EPOCH).expect("after the epoch");
        assert_eq!(since_epoch.as_millis(), 8_640_000_000_000_000);
    }

    #[test]
    fn a_browser_time_value_outside_the_ecmascript_range_gives_the_epoch() {
        for invalid in [
            -1.0,
            -0.5,
            8.64e15 + 1.0,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ] {
            assert_eq!(
                browser_time::from_epoch_millis(invalid),
                UNIX_EPOCH,
                "{invalid}"
            );
        }
    }

    #[test]
    fn the_system_wall_clock_reads_the_real_time() {
        assert!(WallClock::system().now() > UNIX_EPOCH);
    }

    #[test]
    fn a_wall_clock_debug_text_tells_the_real_clock_from_a_shared_one() {
        assert_eq!(
            format!("{:?}", WallClock::system()),
            "WallClock { system: true }"
        );
        let manual = ManualClock::at_unix_secs(START_SECS);
        assert_eq!(
            format!("{:?}", manual.wall_clock()),
            "WallClock { system: false }"
        );
    }

    #[test]
    fn a_manual_wall_clock_follows_the_clock_it_was_made_from() {
        let manual = ManualClock::at_unix_secs(START_SECS);
        let wall = manual.wall_clock();
        assert_eq!(wall.now(), start());
        manual.advance(Duration::from_secs(7));
        assert_eq!(wall.now(), start() + Duration::from_secs(7));
        manual.set_back(Duration::from_secs(10));
        assert_eq!(wall.now(), start() - Duration::from_secs(3));
    }

    #[test]
    fn clones_of_a_manual_wall_clock_share_one_time() {
        let manual = ManualClock::at_unix_secs(START_SECS);
        let wall = manual.wall_clock();
        let clone = wall.clone();
        manual.advance(Duration::from_secs(1));
        assert_eq!(clone.now(), wall.now());
    }
}
