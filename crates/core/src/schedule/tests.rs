// SPDX-License-Identifier: AGPL-3.0-only
//! The due rule of a periodic run.

use std::time::Duration;

use super::period_elapsed;

#[test]
fn a_periodic_run_is_due_in_a_new_open_after_a_full_period_and_when_the_clock_went_back() {
    let day = Duration::from_hours(24);
    let due = |last, now| period_elapsed(last, now, day);
    assert!(due(None, 0));
    assert!(!due(Some(1_000), 1_000));
    assert!(!due(Some(1_000), 1_000 + day.as_secs() - 1));
    assert!(due(Some(1_000), 1_000 + day.as_secs()));
    assert!(due(Some(1_000), 1_000 + day.as_secs() + 1));
    assert!(due(Some(1_000), 999), "a clock set back is due");
}

#[test]
fn the_period_is_the_argument() {
    let hour = Duration::from_hours(1);
    assert!(!period_elapsed(Some(0), 3_599, hour));
    assert!(period_elapsed(Some(0), 3_600, hour));
    assert!(!period_elapsed(Some(0), 3_600, Duration::from_hours(2)));
}
