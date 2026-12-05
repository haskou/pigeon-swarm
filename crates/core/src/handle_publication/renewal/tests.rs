// SPDX-License-Identifier: AGPL-3.0-only
//! One test per rule of the renewal verdicts (spec 3.6.5, "Expiry").

use pigeon_crypto::handle::name::HandleName;

use super::*;

const START: u64 = 1_800_000_000;
const DAY: u64 = SECONDS_PER_DAY;
const FULL: IndexKeys = IndexKeys {
    full_handle: true,
    name: false,
};
const NAME: IndexKeys = IndexKeys {
    full_handle: false,
    name: true,
};
const BOTH: IndexKeys = IndexKeys {
    full_handle: true,
    name: true,
};

fn published(state: PublicationState) -> Published {
    Published {
        name: HandleName::from_canonical(b"alice").unwrap(),
        state,
    }
}

fn step(kind: HandleKind, keys: IndexKeys) -> HandleStep {
    HandleStep {
        kind,
        name: HandleName::from_canonical(b"alice").unwrap(),
        keys,
    }
}

#[test]
fn a_day_is_86400_seconds() {
    assert_eq!(SECONDS_PER_DAY, 86_400);
}

#[test]
fn a_renewal_is_due_at_exactly_the_day_count_and_not_one_second_before() {
    assert!(renew_due(START, START + 60 * DAY, 60));
    assert!(!renew_due(START, START + 60 * DAY - 1, 60));
    assert!(!renew_due(START, START + 59 * DAY, 60));
}

#[test]
fn a_clock_before_the_entries_is_never_due_and_nothing_overflows() {
    assert!(!renew_due(START, START - 1, 60));
    assert!(!renew_due(u64::MAX, u64::MAX - 1, 80));
    assert!(renew_due(u64::MAX, u64::MAX, 80));
}

#[test]
fn the_renewal_of_each_state_republishes_every_key_the_state_holds_under_the_same_name() {
    for (state, keys) in [
        (PublicationState::FullHandleOnly, FULL),
        (PublicationState::FindableByName, BOTH),
    ] {
        let planned = plan_renewal(Some(&published(state)), Some(START), START + 60 * DAY, 60);
        assert_eq!(planned, Some(step(HandleKind::Entry, keys)));
    }
}

#[test]
fn no_renewal_is_planned_a_day_early_or_when_nothing_is_held() {
    let findable = published(PublicationState::FindableByName);
    assert_eq!(
        plan_renewal(Some(&findable), Some(START), START + 59 * DAY, 60),
        None
    );
    let withdrawn = published(PublicationState::NotPublished);
    assert_eq!(
        plan_renewal(Some(&withdrawn), Some(START), START + 90 * DAY, 60),
        None
    );
    assert_eq!(plan_renewal(None, None, START + 90 * DAY, 60), None);
}

#[test]
fn an_oldest_entry_time_that_is_not_known_is_due_at_once() {
    let findable = published(PublicationState::FindableByName);
    assert!(plan_renewal(Some(&findable), None, START, 60).is_some());
    assert_eq!(next_renewal(Some(&findable), None, 60), Some(60 * DAY));
}

#[test]
fn the_next_renewal_is_the_oldest_entry_plus_the_day_count_and_none_when_nothing_is_held() {
    let findable = published(PublicationState::FindableByName);
    assert_eq!(
        next_renewal(Some(&findable), Some(START), 45),
        Some(START + 45 * DAY)
    );
    assert_eq!(
        next_renewal(
            Some(&published(PublicationState::NotPublished)),
            Some(START),
            60
        ),
        None
    );
    assert_eq!(next_renewal(None, None, 60), None);
}

#[test]
fn a_step_is_a_renewal_only_when_it_republishes_every_key_the_same_name_holds() {
    let both = Some(published(PublicationState::FindableByName));
    let full = Some(published(PublicationState::FullHandleOnly));
    assert!(step(HandleKind::Entry, BOTH).renews(both.as_ref()));
    assert!(step(HandleKind::Entry, FULL).renews(full.as_ref()));
    // Fewer keys than the name holds leave one entry older: no renewal.
    assert!(!step(HandleKind::Entry, FULL).renews(both.as_ref()));
    // A step that adds the name key to state 2 is a new entry, not a renewal.
    assert!(!step(HandleKind::Entry, NAME).renews(full.as_ref()));
    assert!(!step(HandleKind::Withdrawal, BOTH).renews(both.as_ref()));
    assert!(!step(HandleKind::Entry, BOTH).renews(None));
    // A name in state 1 holds no entry: an entry for it is a new publication, never a renewal.
    let withdrawn = Some(published(PublicationState::NotPublished));
    assert!(!step(HandleKind::Entry, FULL).renews(withdrawn.as_ref()));
    let other = Some(Published {
        name: HandleName::from_canonical(b"bob").unwrap(),
        state: PublicationState::FindableByName,
    });
    assert!(!step(HandleKind::Entry, BOTH).renews(other.as_ref()));
}

#[test]
fn a_renewal_starts_the_oldest_time_again_at_its_own_time() {
    let both = published(PublicationState::FindableByName);
    let renewal = step(HandleKind::Entry, BOTH);
    assert_eq!(
        renewal.entries_from_after(Some(&both), Some(START), START + 60 * DAY),
        Some(START + 60 * DAY)
    );
}

#[test]
fn the_first_entry_of_a_name_and_the_entry_after_a_rename_start_at_their_own_time() {
    let first = step(HandleKind::Entry, FULL);
    assert_eq!(first.entries_from_after(None, None, START), Some(START));
    let old = Published {
        name: HandleName::from_canonical(b"bob").unwrap(),
        state: PublicationState::NotPublished,
    };
    assert_eq!(
        first.entries_from_after(Some(&old), None, START + DAY),
        Some(START + DAY)
    );
}

#[test]
fn an_added_key_keeps_the_older_time_of_the_entry_that_is_still_held() {
    // State 2 at day 0, state 3 at day 50: the full-handle entry is from day 0.
    let full = published(PublicationState::FullHandleOnly);
    let added = step(HandleKind::Entry, NAME);
    assert_eq!(
        added.entries_from_after(Some(&full), Some(START), START + 50 * DAY),
        Some(START)
    );
}

#[test]
fn an_added_key_with_an_unknown_oldest_time_stays_unknown_and_never_later_than_it_was() {
    let full = published(PublicationState::FullHandleOnly);
    let added = step(HandleKind::Entry, NAME);
    assert_eq!(added.entries_from_after(Some(&full), None, START), Some(0));
    // A signed time below the stored one (the clock behind) lowers it.
    assert_eq!(
        added.entries_from_after(Some(&full), Some(START + 5), START),
        Some(START)
    );
}

#[test]
fn a_withdrawal_keeps_the_time_for_what_is_left_and_clears_it_when_nothing_is_left() {
    let both = published(PublicationState::FindableByName);
    assert_eq!(
        step(HandleKind::Withdrawal, NAME).entries_from_after(
            Some(&both),
            Some(START),
            START + DAY
        ),
        Some(START)
    );
    assert_eq!(
        step(HandleKind::Withdrawal, BOTH).entries_from_after(
            Some(&both),
            Some(START),
            START + DAY
        ),
        None
    );
}

#[test]
fn held_entries_are_never_without_a_time_and_no_entries_never_have_one() {
    assert_eq!(
        held_entries_from(PublicationState::FindableByName, None),
        Some(0)
    );
    assert_eq!(
        held_entries_from(PublicationState::FullHandleOnly, Some(9)),
        Some(9)
    );
    assert_eq!(
        held_entries_from(PublicationState::NotPublished, Some(9)),
        None
    );
}
