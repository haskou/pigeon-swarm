// SPDX-License-Identifier: AGPL-3.0-only
//! The schedule of the periodic re-check (ADR 0027 O1): the bounds, the floor,
//! the reset by another fetch, no check while locked, one draw per network.
//! The draw source is a script of chosen values: the schedule makes no
//! cryptographic decision, it only turns draws into times.

mod first_check;
mod older_list;

use std::{cell::RefCell, collections::VecDeque, time::Duration};

use super::{RECHECK_FLOOR, RecheckSchedule, RecheckSettings, RecheckSettingsError, UniformDraw};
use crate::{identifiers::NetworkId, test_network::sdk_network as network};

/// Answers `below(bound)` from a script, and remembers every bound it was
/// asked for.
struct Script {
    values: RefCell<VecDeque<u64>>,
    bounds: RefCell<Vec<u64>>,
}

impl Script {
    fn of(values: &[u64]) -> Self {
        Self {
            values: RefCell::new(values.iter().copied().collect()),
            bounds: RefCell::new(Vec::new()),
        }
    }
}

impl UniformDraw for &Script {
    fn below(&self, bound: u64) -> u64 {
        self.bounds.borrow_mut().push(bound);
        self.values.borrow_mut().pop_front().unwrap_or(0)
    }
}

/// Unlocks `schedule` at the start of the clock with every first check behind it:
/// each network draws its interval, in order.
fn unlock_after_first_checks(schedule: &mut RecheckSchedule<&Script>, networks: &[NetworkId]) {
    schedule.unlock(Duration::ZERO, networks);
    for network in networks {
        schedule.note_fetch(Duration::ZERO, network);
    }
}

const fn minutes(count: u64) -> Duration {
    Duration::from_secs(count * 60)
}

/// Spec 3.2 (re-check): by default the next check lands 15 to 45 minutes after
/// one that worked, as literal seconds (900 to 2 700), whatever the source draws.
#[test]
fn under_the_default_settings_every_draw_lands_between_fifteen_and_forty_five_minutes() {
    for (draw, due_seconds) in [
        (0, 900),
        (1, 901),
        (1_799, 2_699),
        (1_800, 2_700),
        (1_801, 2_700),
        (u64::MAX, 2_700),
    ] {
        let script = Script::of(&[draw]);
        let mut schedule = RecheckSchedule::new(RecheckSettings::default(), &script);

        unlock_after_first_checks(&mut schedule, &[network(b"public")]);

        assert_eq!(
            schedule.next_due(),
            Some(Duration::from_secs(due_seconds)),
            "a draw of {draw}"
        );
        assert_eq!(
            *script.bounds.borrow(),
            vec![1_801],
            "the bound of the draw"
        );
    }
}

#[test]
fn a_minimum_below_the_five_minute_floor_is_refused() {
    let result = RecheckSettings::new(
        minutes(5).checked_sub(Duration::from_secs(1)).unwrap(),
        minutes(30),
    );

    assert_eq!(result, Err(RecheckSettingsError::BelowFloor));
    assert_eq!(RECHECK_FLOOR, minutes(5));
}

#[test]
fn the_floor_itself_is_accepted() {
    assert!(RecheckSettings::new(minutes(5), minutes(5)).is_ok());
}

#[test]
fn a_minimum_above_the_maximum_is_refused() {
    let result = RecheckSettings::new(minutes(30), minutes(20));

    assert_eq!(result, Err(RecheckSettingsError::MinimumAboveMaximum));
}

#[test]
fn the_draw_spans_the_bounds_inclusive_and_both_ends_are_reachable() {
    let script = Script::of(&[0, 30 * 60]);
    let mut schedule = RecheckSchedule::new(RecheckSettings::default(), &script);

    unlock_after_first_checks(&mut schedule, &[network(b"public"), network(b"private")]);

    // 15 min to 45 min inclusive is 1 801 whole seconds.
    assert_eq!(*script.bounds.borrow(), vec![1_801, 1_801]);
    assert_eq!(
        schedule.take_due(minutes(15).checked_sub(Duration::from_secs(1)).unwrap()),
        Vec::new()
    );
    assert_eq!(schedule.take_due(minutes(15)), vec![network(b"public")]);
    // `public` ran at 15 minutes and drew 0 again (a script that ran dry), so
    // it is due again at 30 and 44; `private` is due only at 45.
    assert_eq!(schedule.take_due(minutes(44)), vec![network(b"public")]);
    assert_eq!(schedule.take_due(minutes(45)), vec![network(b"private")]);
}

#[test]
fn every_network_has_its_own_draw() {
    let script = Script::of(&[60, 600, 1_200]);
    let mut schedule = RecheckSchedule::new(RecheckSettings::default(), &script);
    let networks = [network(b"a"), network(b"b"), network(b"c")];

    unlock_after_first_checks(&mut schedule, &networks);

    assert_eq!(script.bounds.borrow().len(), 3);
    assert_eq!(
        schedule.next_due(),
        Some(minutes(15) + Duration::from_secs(60))
    );
    assert_eq!(
        schedule.take_due(minutes(15) + Duration::from_secs(600)),
        vec![network(b"a"), network(b"b")]
    );
}

#[test]
fn a_draw_outside_the_bounds_is_clamped_so_the_floor_holds_for_any_source() {
    let script = Script::of(&[u64::MAX]);
    let mut schedule = RecheckSchedule::new(RecheckSettings::default(), &script);

    unlock_after_first_checks(&mut schedule, &[network(b"public")]);

    assert_eq!(schedule.next_due(), Some(minutes(45)));
}

#[test]
fn another_fetch_of_the_own_list_resets_the_timer_of_its_network_only() {
    let script = Script::of(&[0, 0, 0]);
    let mut schedule = RecheckSchedule::new(RecheckSettings::default(), &script);
    let (public, private) = (network(b"public"), network(b"private"));
    unlock_after_first_checks(&mut schedule, &[public.clone(), private.clone()]);

    schedule.note_fetch(minutes(10), &public);

    assert_eq!(schedule.take_due(minutes(15)), vec![private]);
    assert_eq!(schedule.take_due(minutes(24)), Vec::new());
    assert_eq!(schedule.take_due(minutes(25)), vec![public]);
}

#[test]
fn a_check_that_ran_is_scheduled_again_from_now() {
    let script = Script::of(&[0, 0]);
    let mut schedule = RecheckSchedule::new(RecheckSettings::default(), &script);
    unlock_after_first_checks(&mut schedule, &[network(b"public")]);

    assert_eq!(schedule.take_due(minutes(100)).len(), 1);

    assert_eq!(schedule.next_due(), Some(minutes(115)));
    assert_eq!(schedule.take_due(minutes(101)), Vec::new());
}

#[test]
fn nothing_is_due_while_locked() {
    let script = Script::of(&[0, 0]);
    let mut schedule = RecheckSchedule::new(RecheckSettings::default(), &script);
    assert!(!schedule.is_running());
    assert_eq!(schedule.take_due(minutes(1_000)), Vec::new());
    unlock_after_first_checks(&mut schedule, &[network(b"public")]);
    assert!(schedule.is_running());

    schedule.lock();

    assert!(!schedule.is_running());
    assert_eq!(schedule.take_due(minutes(1_000)), Vec::new());
    assert_eq!(schedule.next_due(), None);
}

#[test]
fn a_fetch_while_locked_starts_no_timer() {
    let script = Script::of(&[0]);
    let mut schedule = RecheckSchedule::new(RecheckSettings::default(), &script);

    schedule.note_fetch(Duration::ZERO, &network(b"public"));

    assert_eq!(schedule.next_due(), None);
    assert!(
        script.bounds.borrow().is_empty(),
        "a locked profile draws nothing"
    );
}

#[test]
fn unlocking_again_draws_again() {
    let script = Script::of(&[0, 300]);
    let mut schedule = RecheckSchedule::new(RecheckSettings::default(), &script);
    unlock_after_first_checks(&mut schedule, &[network(b"public")]);
    schedule.lock();

    schedule.unlock(minutes(100), &[network(b"public")]);

    assert_eq!(
        schedule.next_due(),
        Some(minutes(100) + minutes(15) + Duration::from_secs(300))
    );
}
