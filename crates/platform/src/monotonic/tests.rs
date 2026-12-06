// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of the `monotonic` module over a scripted source (a suspend is a
//! jump of the injected reading, never a real sleep), and the real source of
//! the test host.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::source::browser_millis;
#[cfg(unix)]
use super::source::timespec;
use super::{
    ElapsedClock, ManualMonotonicClock, MonotonicClock, Reading, SuspendCountingClock, TimeSource,
    UNREADABLE_READING_STEP,
};

/// LV10 of ADR 0025 section 7: the pending linking of the existing device.
const LV10: Duration = Duration::from_mins(10);
/// LV12 of ADR 0025 section 7: the wait of the new device.
const LV12: Duration = Duration::from_mins(12);
/// An hour with the lid closed.
const SUSPEND: Duration = Duration::from_hours(1);

/// A source that returns whatever the test last set; clones share it.
#[derive(Debug, Clone)]
struct ScriptedSource(Arc<Mutex<Reading>>);

impl ScriptedSource {
    fn new(reading: Reading) -> Self {
        Self(Arc::new(Mutex::new(reading)))
    }

    fn set(&self, reading: Reading) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = reading;
    }
}

impl TimeSource for ScriptedSource {
    fn read(&self) -> Reading {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A native reading `seconds` after the source's own origin.
fn native(seconds: u64) -> Reading {
    Reading::native(Some(Duration::from_secs(seconds)))
}

/// A web reading: `performance.now()` and `Date.now()`, in seconds.
fn web(monotonic_seconds: u64, wall_seconds: u64) -> Reading {
    Reading {
        monotonic: Some(Duration::from_secs(monotonic_seconds)),
        wall: Some(Duration::from_secs(wall_seconds)),
    }
}

/// An origin far from zero, as a real boot-time reading is.
const ORIGIN_SECONDS: u64 = 50_000;
/// A wall origin as on a real device (2027).
const WALL_ORIGIN_SECONDS: u64 = 1_800_000_000;

fn scripted(origin: Reading) -> (ElapsedClock<ScriptedSource>, ScriptedSource) {
    let source = ScriptedSource::new(origin);
    (ElapsedClock::start(source.clone()), source)
}

/// Whether a deadline of `timeout` taken at `started` is over at `now`, the
/// way `PendingLinking::is_expired_at` of `pigeon-sdk` decides it.
fn is_over(started: Duration, now: Duration, timeout: Duration) -> bool {
    now.checked_sub(started)
        .is_some_and(|waited| waited >= timeout)
}

#[test]
fn the_clock_reports_the_time_since_its_start() {
    let (clock, source) = scripted(native(ORIGIN_SECONDS));
    assert_eq!(clock.now(), Duration::ZERO);
    source.set(native(ORIGIN_SECONDS + 90));
    assert_eq!(clock.now(), Duration::from_secs(90));
}

#[test]
fn an_injected_suspend_jump_ends_a_pending_linking_of_lv10() {
    let (clock, source) = scripted(native(ORIGIN_SECONDS));
    source.set(native(ORIGIN_SECONDS + 60));
    let sent_at = clock.now();
    // The lid closes one minute after the send and opens an hour later: the
    // suspend-counting reading jumps by the hour.
    source.set(native(ORIGIN_SECONDS + 60 + SUSPEND.as_secs()));
    assert!(is_over(sent_at, clock.now(), LV10));
}

#[test]
fn an_injected_suspend_jump_ends_the_new_device_wait_of_lv12() {
    let (clock, source) = scripted(native(ORIGIN_SECONDS));
    let accepted_at = clock.now();
    source.set(native(ORIGIN_SECONDS + SUSPEND.as_secs()));
    assert!(is_over(accepted_at, clock.now(), LV12));
}

#[test]
fn without_a_suspend_a_deadline_is_open_until_its_last_second() {
    let (clock, source) = scripted(native(ORIGIN_SECONDS));
    let sent_at = clock.now();
    source.set(native(ORIGIN_SECONDS + LV10.as_secs() - 1));
    assert!(!is_over(sent_at, clock.now(), LV10));
    source.set(native(ORIGIN_SECONDS + LV10.as_secs()));
    assert!(is_over(sent_at, clock.now(), LV10));
}

#[test]
fn on_the_web_a_wall_clock_moved_forward_ends_the_deadline_earlier() {
    let (clock, source) = scripted(web(ORIGIN_SECONDS, WALL_ORIGIN_SECONDS));
    let sent_at = clock.now();
    // `performance.now()` stood still during the suspend; `Date.now()` did not.
    source.set(web(
        ORIGIN_SECONDS + 60,
        WALL_ORIGIN_SECONDS + LV10.as_secs(),
    ));
    assert_eq!(clock.now(), LV10);
    assert!(is_over(sent_at, clock.now(), LV10));
}

#[test]
fn on_the_web_a_wall_clock_moved_back_never_extends_the_deadline() {
    let (clock, source) = scripted(web(ORIGIN_SECONDS, WALL_ORIGIN_SECONDS));
    let sent_at = clock.now();
    source.set(web(
        ORIGIN_SECONDS + LV10.as_secs(),
        WALL_ORIGIN_SECONDS - SUSPEND.as_secs(),
    ));
    assert_eq!(clock.now(), LV10);
    assert!(is_over(sent_at, clock.now(), LV10));
}

#[test]
fn on_the_web_a_wall_clock_set_forward_and_back_cannot_reopen_a_deadline() {
    let (clock, source) = scripted(web(ORIGIN_SECONDS, WALL_ORIGIN_SECONDS));
    let sent_at = clock.now();
    source.set(web(
        ORIGIN_SECONDS + 1,
        WALL_ORIGIN_SECONDS + SUSPEND.as_secs(),
    ));
    assert!(is_over(sent_at, clock.now(), LV10));
    source.set(web(ORIGIN_SECONDS + 2, WALL_ORIGIN_SECONDS + 2));
    assert_eq!(clock.now(), SUSPEND);
    assert!(is_over(sent_at, clock.now(), LV10));
}

#[test]
fn on_the_web_an_unreadable_wall_clock_leaves_the_monotonic_time() {
    let (clock, source) = scripted(web(ORIGIN_SECONDS, WALL_ORIGIN_SECONDS));
    source.set(Reading {
        monotonic: Some(Duration::from_secs(ORIGIN_SECONDS + 30)),
        wall: None,
    });
    assert_eq!(clock.now(), Duration::from_secs(30));
}

#[test]
fn a_source_that_goes_back_never_makes_the_clock_decrease() {
    let (clock, source) = scripted(native(ORIGIN_SECONDS));
    source.set(native(ORIGIN_SECONDS + 100));
    assert_eq!(clock.now(), Duration::from_secs(100));
    source.set(native(ORIGIN_SECONDS + 40));
    assert_eq!(clock.now(), Duration::from_secs(100));
    source.set(native(ORIGIN_SECONDS - 40));
    assert_eq!(clock.now(), Duration::from_secs(100));
}

#[test]
fn an_unreadable_reading_ends_every_open_deadline_at_the_next_read() {
    let (clock, source) = scripted(native(ORIGIN_SECONDS));
    source.set(native(ORIGIN_SECONDS + 5));
    let sent_at = clock.now();
    source.set(Reading::native(None));
    let failed_at = clock.now();
    assert_eq!(failed_at, Duration::from_secs(5) + UNREADABLE_READING_STEP);
    for deadline in [LV10, LV12] {
        assert!(is_over(sent_at, failed_at, deadline), "{deadline:?}");
    }
    // A deadline taken at the failed read ends at the next one, even when the
    // source reads again: the failure is never forgotten. The step is longer
    // than every linking deadline, so no deadline of ADR 0025 section 7
    // survives it.
    source.set(native(ORIGIN_SECONDS + 6));
    let next = clock.now();
    assert_eq!(next, failed_at + UNREADABLE_READING_STEP);
    for deadline in [LV10, LV12] {
        assert!(is_over(failed_at, next, deadline), "{deadline:?}");
    }
}

#[test]
fn an_unreadable_origin_fails_closed_from_the_first_read() {
    let (clock, source) = scripted(Reading::native(None));
    source.set(native(ORIGIN_SECONDS));
    let first = clock.now();
    assert_eq!(first, UNREADABLE_READING_STEP);
    assert!(is_over(first, clock.now(), LV12));
}

#[test]
fn the_report_saturates_instead_of_wrapping() {
    let (clock, source) = scripted(native(0));
    source.set(Reading::native(Some(Duration::MAX)));
    let top = clock.now();
    assert_eq!(top, Duration::from_micros(u64::MAX));
    source.set(Reading::native(None));
    assert_eq!(clock.now(), top);
}

#[test]
fn the_production_clock_advances_and_starts_below_the_unreadable_step() {
    let clock = SuspendCountingClock::start();
    let first = clock.now();
    assert!(
        first < UNREADABLE_READING_STEP,
        "a reading failed: {first:?}"
    );
    // Wait for a visible tick without sleeping; the std deadline turns a
    // frozen clock into a failure instead of a hang.
    let deadline = Instant::now() + Duration::from_secs(5);
    while clock.now() <= first {
        assert!(
            Instant::now() < deadline,
            "the clock did not advance in 5 s"
        );
    }
    assert!(clock.now() < UNREADABLE_READING_STEP);
}

#[test]
fn the_production_clock_is_usable_as_a_shared_port() {
    let shared: Arc<dyn MonotonicClock> = Arc::new(SuspendCountingClock::start());
    let thread_clock = Arc::clone(&shared);
    let there = std::thread::spawn(move || thread_clock.now())
        .join()
        .expect("the reading thread finished");
    assert!(shared.now() >= there);
}

/// The clock id is pinned: the Docker test host never suspends
/// (`CLOCK_BOOTTIME` equals `CLOCK_MONOTONIC` there), so only this pin catches
/// a change to a clock that stops during a suspend.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn the_linux_source_is_pinned_to_clock_boottime() {
    assert_eq!(
        super::source::SUSPEND_COUNTING_CLOCK,
        rustix::time::ClockId::Boottime
    );
}

/// The Linux source is `CLOCK_BOOTTIME`: its reading lies between two direct
/// `CLOCK_BOOTTIME` reads. On a host that was ever suspended `CLOCK_MONOTONIC`
/// is below that range (it lags by the total suspend time).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn the_linux_source_reads_clock_boottime() {
    use rustix::time::{ClockId, clock_gettime};

    let boot_time = || timespec::to_duration(clock_gettime(ClockId::Boottime));
    let before = boot_time().expect("CLOCK_BOOTTIME");
    let reading = super::source::PlatformSource.read();
    let after = boot_time().expect("CLOCK_BOOTTIME");
    let monotonic = reading.monotonic.expect("a native reading");
    assert!(
        before <= monotonic && monotonic <= after,
        "{before:?} {monotonic:?} {after:?}"
    );
    assert_eq!(reading.wall, None, "native targets have no wall bound");
}

/// The clock id is pinned on Apple targets too: there `CLOCK_MONOTONIC` is the
/// clock that counts the time the system is asleep, and a test run does not
/// sleep, so only this pin catches a change to a clock that stops.
#[cfg(target_vendor = "apple")]
#[test]
fn the_apple_source_is_pinned_to_clock_monotonic() {
    assert_eq!(
        super::source::SUSPEND_COUNTING_CLOCK,
        rustix::time::ClockId::Monotonic
    );
}

/// The Apple source reads the pinned clock: its reading lies between two direct
/// `CLOCK_MONOTONIC` reads, so a source that read another clock (the calendar,
/// or a clock with another origin) is outside that range. The twin of
/// `the_linux_source_reads_clock_boottime`.
#[cfg(target_vendor = "apple")]
#[test]
fn the_apple_source_reads_clock_monotonic() {
    use rustix::time::{ClockId, clock_gettime};

    let pinned = || timespec::to_duration(clock_gettime(ClockId::Monotonic));
    let before = pinned().expect("CLOCK_MONOTONIC");
    let reading = super::source::PlatformSource.read();
    let after = pinned().expect("CLOCK_MONOTONIC");
    let monotonic = reading.monotonic.expect("a native reading");
    assert!(
        before <= monotonic && monotonic <= after,
        "{before:?} {monotonic:?} {after:?}"
    );
    assert_eq!(reading.wall, None, "native targets have no wall bound");
}

#[cfg(unix)]
#[test]
fn a_kernel_timespec_converts_to_its_duration() {
    let time = rustix::time::Timespec {
        tv_sec: 12_345,
        tv_nsec: 999_999_999,
    };
    assert_eq!(
        timespec::to_duration(time),
        Some(Duration::new(12_345, 999_999_999))
    );
}

#[cfg(unix)]
#[test]
fn an_impossible_timespec_counts_as_unreadable() {
    for (tv_sec, tv_nsec) in [(-1, 0), (0, -1), (0, 1_000_000_000), (i64::MIN, 0)] {
        let time = rustix::time::Timespec { tv_sec, tv_nsec };
        assert_eq!(timespec::to_duration(time), None, "{tv_sec} {tv_nsec}");
    }
}

#[test]
fn a_browser_time_value_keeps_its_fraction() {
    assert_eq!(
        browser_millis::to_duration(1_500.25),
        Some(Duration::from_micros(1_500_250))
    );
    assert_eq!(browser_millis::to_duration(0.0), Some(Duration::ZERO));
    assert_eq!(browser_millis::to_duration(-0.0), Some(Duration::ZERO));
}

#[test]
fn an_impossible_browser_time_value_counts_as_unreadable() {
    for invalid in [
        -0.001,
        -1.0,
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::MAX,
    ] {
        assert_eq!(browser_millis::to_duration(invalid), None, "{invalid}");
    }
}

// ---- The test double `ManualMonotonicClock` ----

#[test]
fn the_stopped_double_reads_zero_at_every_read() {
    let clock = ManualMonotonicClock::stopped();

    for _ in 0..5 {
        assert_eq!(clock.now(), Duration::ZERO);
    }
}

#[test]
fn the_stepping_double_moves_one_step_per_read() {
    let step = Duration::from_millis(7);
    let clock = ManualMonotonicClock::stepping(step);

    let readings: Vec<Duration> = (0..4).map(|_| clock.now()).collect();

    assert_eq!(
        readings,
        [
            Duration::ZERO,
            step,
            Duration::from_millis(14),
            Duration::from_millis(21)
        ]
    );
}

#[test]
fn advancing_the_manual_double_moves_every_holder_of_the_handle() {
    let handle = ManualMonotonicClock::stopped();
    let held_by_the_code_under_test: Arc<dyn MonotonicClock> = Arc::new(handle.clone());
    assert_eq!(held_by_the_code_under_test.now(), Duration::ZERO);

    handle.advance(LV10);
    assert_eq!(held_by_the_code_under_test.now(), LV10);
    handle.advance(SUSPEND);

    assert_eq!(held_by_the_code_under_test.now(), LV10 + SUSPEND);
    assert_eq!(handle.now(), LV10 + SUSPEND);
}

#[test]
fn the_manual_double_never_decreases() {
    let clock = ManualMonotonicClock::stepping(Duration::from_secs(1));
    let mut last = Duration::ZERO;
    for _ in 0..3 {
        clock.advance(Duration::ZERO);
        let now = clock.now();
        assert!(now >= last, "{now:?} after {last:?}");
        last = now;
    }

    // At the top of the range the time saturates instead of wrapping to zero.
    clock.advance(Duration::MAX);
    let at_the_top = clock.now();
    clock.advance(Duration::from_secs(1));

    assert!(clock.now() >= at_the_top);
    assert_eq!(clock.now(), Duration::from_nanos(u64::MAX));
}
