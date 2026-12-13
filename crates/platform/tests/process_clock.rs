// SPDX-License-Identifier: AGPL-3.0-only
//! The suspend-counting clock has one origin per process: every reader gets the
//! same clock, so a deadline measured by one reader can never be checked
//! against a clock that started later and reports less time.

use std::sync::Arc;

use pigeon_platform::monotonic::{MonotonicClock, SuspendCountingClock};

#[test]
fn every_reader_gets_the_one_clock_of_the_process() {
    let first = SuspendCountingClock::process();
    let second = SuspendCountingClock::process();
    assert!(Arc::ptr_eq(&first, &second));
}

#[test]
fn a_later_reader_never_sees_less_time_than_an_earlier_one() {
    let earlier = SuspendCountingClock::process().now();
    let later = SuspendCountingClock::process().now();
    assert!(later >= earlier);
}

#[test]
fn a_deadline_taken_on_one_reader_runs_on_another() {
    let deadline_reader: Arc<dyn MonotonicClock> = SuspendCountingClock::process();
    let started = deadline_reader.now();
    std::thread::sleep(std::time::Duration::from_millis(5));
    let other_reader: Arc<dyn MonotonicClock> = SuspendCountingClock::process();
    assert!(other_reader.now() >= started + std::time::Duration::from_millis(5));
}
