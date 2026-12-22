// SPDX-License-Identifier: AGPL-3.0-only
//! The first check of every network in one open of the profile, and the wait after a check that
//! failed (ADR 0027 O1 and section 10).

use std::{sync::Arc, time::Duration};

use pigeon_proto::identity_records::MAX_NETWORKS;

use super::{Script, minutes};
use crate::{
    own_recheck::{
        LONGEST_SEND_WAIT, OpenChecks, RECHECK_FLOOR, RecheckSchedule, RecheckSettings,
        RecheckSettingsError,
    },
    test_network::sdk_network as network,
};

const SECOND: Duration = Duration::from_secs(1);

fn with_waits(retry: Duration, send: Duration) -> Result<RecheckSettings, RecheckSettingsError> {
    RecheckSettings::default().with_waits(retry, send)
}

#[test]
fn the_default_waits_are_five_minutes_and_ten_seconds() {
    let settings = RecheckSettings::default();

    assert_eq!(settings.retry_wait(), minutes(5));
    assert_eq!(settings.send_wait(), Duration::from_secs(10));
    assert_eq!(LONGEST_SEND_WAIT, Duration::from_secs(10));
    let narrow = RecheckSettings::new(minutes(5), minutes(6)).unwrap();
    assert_eq!(narrow.retry_wait(), minutes(5));
    assert_eq!(narrow.send_wait(), Duration::from_secs(10));
}

#[test]
fn a_retry_wait_below_the_floor_is_refused() {
    let below = RECHECK_FLOOR.checked_sub(SECOND).unwrap();

    assert_eq!(
        with_waits(below, SECOND),
        Err(RecheckSettingsError::RetryBelowFloor)
    );
}

#[test]
fn a_retry_wait_above_the_minimum_interval_is_refused() {
    assert_eq!(
        with_waits(minutes(15) + SECOND, SECOND),
        Err(RecheckSettingsError::RetryAboveMinimum)
    );
}

#[test]
fn a_send_wait_of_zero_is_refused() {
    assert_eq!(
        with_waits(minutes(5), Duration::ZERO),
        Err(RecheckSettingsError::SendWaitZero)
    );
}

#[test]
fn a_send_wait_above_ten_seconds_is_refused() {
    assert_eq!(
        with_waits(minutes(5), Duration::from_millis(10_001)),
        Err(RecheckSettingsError::SendWaitTooLong)
    );
}

#[test]
fn the_limits_of_both_waits_are_accepted_and_the_interval_stays() {
    for (retry, send) in [(minutes(5), SECOND), (minutes(15), 10 * SECOND)] {
        let settings = with_waits(retry, send).unwrap();

        assert_eq!((settings.retry_wait(), settings.send_wait()), (retry, send));
        assert_eq!(settings.minimum(), minutes(15));
        assert_eq!(settings.maximum(), minutes(45));
    }
}

#[test]
fn the_first_check_of_every_network_is_due_at_the_start() {
    let script = Script::of(&[]);
    let mut schedule = RecheckSchedule::new(RecheckSettings::default(), &script);
    let networks = [network(b"a"), network(b"b"), network(b"c")];

    schedule.unlock(minutes(7), &networks);

    assert_eq!(schedule.next_due(), Some(minutes(7)));
    assert_eq!(schedule.take_due(minutes(7)), networks);
    assert!(script.bounds.borrow().is_empty(), "no draw delays it");
}

/// Each check is one connection more, so a list of any length starts no more of them at once.
#[test]
fn the_networks_over_the_most_a_client_is_in_are_due_at_the_next_call() {
    let script = Script::of(&[]);
    let mut schedule = RecheckSchedule::new(RecheckSettings::default(), &script);
    let networks: Vec<_> = (0..=MAX_NETWORKS)
        .map(|number| network(format!("n{number}").as_bytes()))
        .collect();
    schedule.unlock(Duration::ZERO, &networks);

    assert_eq!(
        schedule.take_due(Duration::ZERO),
        networks[..MAX_NETWORKS].to_vec()
    );
    assert_eq!(schedule.next_due(), Some(Duration::ZERO), "one stays due");
    assert_eq!(
        schedule.take_due(10 * SECOND),
        networks[MAX_NETWORKS..].to_vec()
    );
}

#[test]
fn a_check_that_did_not_work_is_due_again_after_the_retry_wait_every_time() {
    let script = Script::of(&[]);
    let settings = with_waits(minutes(6), SECOND).unwrap();
    let mut schedule = RecheckSchedule::new(settings, &script);
    let public = network(b"public");
    schedule.unlock(Duration::ZERO, std::slice::from_ref(&public));

    for try_at in [0, 6, 12, 18] {
        assert_eq!(schedule.next_due(), Some(minutes(try_at)));
        assert_eq!(schedule.take_due(minutes(try_at)), vec![public.clone()]);
    }

    assert!(script.bounds.borrow().is_empty(), "the wait is not drawn");
}

#[test]
fn a_network_that_worked_does_not_change_the_wait_of_another() {
    let script = Script::of(&[0]);
    let mut schedule = RecheckSchedule::new(RecheckSettings::default(), &script);
    let (public, private) = (network(b"public"), network(b"private"));
    schedule.unlock(Duration::ZERO, &[public.clone(), private.clone()]);
    schedule.take_due(Duration::ZERO);

    schedule.note_fetch(Duration::ZERO, &public);

    assert_eq!(schedule.take_due(minutes(5)), vec![private]);
    assert_eq!(schedule.take_due(minutes(9)), Vec::new());
}

/// A stop and a start cost no password, so they must not buy a check.
#[test]
fn a_second_schedule_of_one_open_goes_on_from_the_last_try() {
    let script = Script::of(&[60]);
    let open = Arc::new(OpenChecks::new());
    let start = |now| {
        let mut schedule =
            RecheckSchedule::in_open(RecheckSettings::default(), &script, Arc::clone(&open));
        schedule.unlock(now, &[network(b"public")]);
        schedule
    };
    let mut first = start(Duration::ZERO);
    assert_eq!(first.take_due(Duration::ZERO).len(), 1);

    assert_eq!(start(minutes(2)).next_due(), Some(minutes(5)));
    let mut late = start(minutes(9));
    assert_eq!(late.next_due(), Some(minutes(9)), "the wait is over");
    late.take_due(minutes(9));
    late.note_fetch(minutes(9), &network(b"public"));
    script.values.borrow_mut().push_back(120);

    assert_eq!(
        start(minutes(10)).next_due(),
        Some(minutes(10) + minutes(15) + Duration::from_secs(120)),
        "a draw of its own after a check that worked"
    );
}
