// SPDX-License-Identifier: AGPL-3.0-only
//! The state of the expiry sweep of an open profile: when it is due.

use super::*;

const DAY: u64 = 24 * 60 * 60;

#[test]
fn no_receiver_running_is_due_at_once() {
    assert!(SeenSweep::default().due(1_000));
}

#[test]
fn a_receiver_that_has_not_caught_up_holds_the_sweep_back() {
    let sweep = SeenSweep::default();
    let mut first = sweep.seat();
    let _second = sweep.seat();

    assert!(!sweep.due(1_000), "nobody has caught up");
    first.caught_up();
    assert!(!sweep.due(1_000), "one of two has caught up");
}

#[test]
fn the_sweep_is_due_once_every_receiver_has_caught_up() {
    let sweep = SeenSweep::default();
    let (mut first, mut second) = (sweep.seat(), sweep.seat());
    first.caught_up();
    second.caught_up();

    assert!(sweep.due(1_000));
}

#[test]
fn catching_up_twice_counts_once() {
    let sweep = SeenSweep::default();
    let mut first = sweep.seat();
    let _second = sweep.seat();
    first.caught_up();
    first.caught_up();

    assert!(!sweep.due(1_000), "the second receiver has not caught up");
}

#[test]
fn a_receiver_that_stops_leaves_the_others_to_decide() {
    let sweep = SeenSweep::default();
    let mut first = sweep.seat();
    let second = sweep.seat();
    first.caught_up();
    assert!(!sweep.due(1_000));

    drop(second);

    assert!(sweep.due(1_000));
}

#[test]
fn a_receiver_that_stops_after_catching_up_does_not_leave_a_count_behind() {
    let sweep = SeenSweep::default();
    {
        let mut gone = sweep.seat();
        gone.caught_up();
    }
    let _fresh = sweep.seat();

    assert!(!sweep.due(1_000), "the new receiver has not caught up");
}

#[test]
fn after_a_sweep_the_next_is_due_one_period_later_and_not_before() {
    let sweep = SeenSweep::default();
    sweep.swept(1_000);

    assert!(!sweep.due(1_000));
    assert!(!sweep.due(1_000 + DAY - 1));
    assert!(sweep.due(1_000 + DAY));
    assert!(sweep.due(1_000 + DAY + 1));
}

#[test]
fn a_clock_set_back_before_the_last_sweep_counts_as_due() {
    let sweep = SeenSweep::default();
    sweep.swept(1_000_000);

    assert!(sweep.due(999_999));
}

#[test]
fn the_period_is_one_day() {
    assert_eq!(SWEEP_PERIOD.as_secs(), DAY);
}
