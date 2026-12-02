// SPDX-License-Identifier: AGPL-3.0-only
//! `ThisDeviceDisplaced` (ADR 0027 section 2.4, card C1): rules (a) and (b),
//! judged on each list alone against the fixed listing id, raised once per
//! key and once per id for the own key, and the lower-id evidence of section
//! 2.2 step 2. Real dual-signed lists, real keys; "verifies no signature" is
//! read from the thread's signature counter and shown with corrupted copies.

use super::notice::OwnDeviceNoticeKind::{DeviceAdded, ThisDeviceDisplaced};
use super::observed_set::{ObservedKeyState, ObservedSet};
use super::tests::{Owner, about, key_ordered, raised};
use crate::dual_signature::verification_count::{self, NONE, ONE_DUAL_VERIFY};
use crate::mothers::device_auth_public_key;
use crate::mothers::{SignatureHalf, flipped_device_list};
use crate::test_directory::device;

/// Observes `bytes`, which must verify once, and returns the new set.
fn observe_verifying_once(owner: &Owner, bytes: &[u8], observed: &ObservedSet) -> ObservedSet {
    verification_count::take();
    let transition = owner.observe(bytes, observed);
    assert_eq!(verification_count::take(), ONE_DUAL_VERIFY);
    transition.observed().clone()
}

/// A corrupted copy of `bytes` is no evidence against `observed`: nothing
/// verified, nothing changed, nothing raised.
fn assert_free_replay(owner: &Owner, bytes: &[u8], observed: &ObservedSet, case: &str) {
    verification_count::take();
    let transition = owner
        .try_observe(
            &flipped_device_list(bytes, SignatureHalf::Classical),
            observed,
        )
        .unwrap_or_else(|error| panic!("{case}: {error:?}"));
    assert_eq!(verification_count::take(), NONE, "{case}");
    assert!(transition.changes_nothing(), "{case}");
    assert_eq!(transition.notices(), [], "{case}");
}

#[test]
fn a_held_key_moved_under_the_own_device_id_raises_this_device_displaced() {
    let owner = Owner::new();
    let held = key_ordered(&owner.own, true);
    let observed = owner.baseline(&[(1, owner.own, false), (2, held, false)]);
    let list = owner.list(2, &[(1, owner.own, false), (1, held, false)]);
    verification_count::take();
    let transition = owner.observe(&list, &observed);
    assert_eq!(verification_count::take(), ONE_DUAL_VERIFY);
    assert_eq!(
        raised(&transition),
        vec![about(ThisDeviceDisplaced, 1, held)]
    );
    // The lower id is joined too.
    assert_eq!(
        transition.observed().status(&held),
        Some((device(1), ObservedKeyState::Listed))
    );
}

#[test]
fn the_own_key_moved_under_a_larger_held_key_id_raises_this_device_displaced() {
    let owner = Owner::new();
    let held = key_ordered(&owner.own, true);
    let observed = owner.baseline(&[(1, owner.own, false), (2, held, false)]);
    let list = owner.list(2, &[(2, owner.own, false), (2, held, false)]);
    let transition = owner.observe(&list, &observed);
    assert_eq!(
        raised(&transition),
        vec![about(ThisDeviceDisplaced, 2, owner.own)]
    );
    // A higher id is not taken: the set keeps the own key under 1.
    assert_eq!(
        transition.observed().status(&owner.own),
        Some((device(1), ObservedKeyState::Listed))
    );
}

#[test]
fn the_own_key_under_an_unheld_id_raises_this_device_displaced() {
    let owner = Owner::new();
    let observed = owner.baseline(&[(3, owner.own, false)]);
    // No key holds id 1; it is lower than the listing id, so it is joined.
    let list = owner.list(2, &[(1, owner.own, false)]);
    let transition = owner.observe(&list, &observed);
    assert_eq!(
        raised(&transition),
        vec![about(ThisDeviceDisplaced, 1, owner.own)]
    );
    assert_eq!(
        transition.observed().status(&owner.own),
        Some((device(1), ObservedKeyState::Listed))
    );
}

#[test]
fn the_own_key_under_a_higher_id_raises_this_device_displaced() {
    let owner = Owner::new();
    let observed = owner.baseline(&[(1, owner.own, false)]);
    let list = owner.list(2, &[(5, owner.own, false)]);
    let transition = owner.observe(&list, &observed);
    assert_eq!(
        raised(&transition),
        vec![about(ThisDeviceDisplaced, 5, owner.own)]
    );
    assert_eq!(
        transition.observed().status(&owner.own),
        Some((device(1), ObservedKeyState::Listed))
    );
}

#[test]
fn a_second_other_id_for_the_own_key_raises_again() {
    let owner = Owner::new();
    let observed = owner.baseline(&[(1, owner.own, false)]);
    let under_four = owner.list(2, &[(4, owner.own, false)]);
    let transition = owner.observe(&under_four, &observed);
    assert_eq!(
        raised(&transition),
        vec![about(ThisDeviceDisplaced, 4, owner.own)]
    );
    let observed = transition.observed().clone();
    assert_free_replay(&owner, &under_four, &observed, "the same list again");
    // One notice per id: a third id raises again.
    let under_five = owner.list(3, &[(5, owner.own, false)]);
    let transition = owner.observe(&under_five, &observed);
    assert_eq!(
        raised(&transition),
        vec![about(ThisDeviceDisplaced, 5, owner.own)]
    );
    let observed = transition.observed().clone();
    // The same id again, in another list, raises nothing.
    let again_four = owner.list(4, &[(4, owner.own, false)]);
    assert_free_replay(&owner, &again_four, &observed, "id 4 in another list");
}

#[test]
fn a_stale_list_that_lowers_the_own_id_does_not_hide_a_later_displacement() {
    let owner = Owner::new();
    let observed = owner.baseline(&[(3, owner.own, false)]);
    // An old list that lists the own key under 1: the set's id for it drops
    // to 1, rule (b) raises at 1.
    let stale = owner.list(1, &[(1, owner.own, false)]);
    let transition = owner.observe(&stale, &observed);
    assert_eq!(
        raised(&transition),
        vec![about(ThisDeviceDisplaced, 1, owner.own)]
    );
    let observed = transition.observed().clone();
    assert_eq!(
        observed.status(&owner.own).map(|(id, _)| id),
        Some(device(1))
    );
    // A larger key under the listing id 3 still displaces this device at
    // every holder that took the own key under 3.
    let larger = key_ordered(&owner.own, true);
    let later = owner.list(5, &[(1, owner.own, false), (3, larger, false)]);
    let transition = owner.observe(&later, &observed);
    assert_eq!(
        raised(&transition),
        vec![
            about(DeviceAdded, 3, larger),
            about(ThisDeviceDisplaced, 3, larger)
        ]
    );
}

#[test]
fn a_replayed_displacing_or_id_lowering_list_verifies_no_signature_and_raises_nothing() {
    let owner = Owner::new();
    let tombstone = key_ordered(&owner.own, true);
    let sibling = device_auth_public_key();
    let observed = owner.recovered(&[
        (1, owner.own, false),
        (2, tombstone, true),
        (4, sibling, false),
    ]);
    let larger = key_ordered(&owner.own, true);
    // Each list carries the tombstone, so only its own rule fires on it.
    let lists = [
        (
            "rule (a)",
            owner.list(
                2,
                &[
                    (1, owner.own, false),
                    (1, larger, false),
                    (2, tombstone, true),
                ],
            ),
        ),
        (
            "rule (b)",
            owner.list(3, &[(6, owner.own, false), (2, tombstone, true)]),
        ),
        (
            "rule (c)",
            owner.list(4, &[(1, owner.own, false), (2, tombstone, false)]),
        ),
        (
            "lower id",
            owner.list(5, &[(1, owner.own, false), (2, sibling, false)]),
        ),
    ];
    let mut observed = observed;
    for (_, bytes) in &lists {
        observed = observe_verifying_once(&owner, bytes, &observed);
    }
    for (case, bytes) in &lists {
        assert_free_replay(&owner, bytes, &observed, case);
    }
}

#[test]
fn a_lower_id_for_a_held_key_is_verified_once_and_joined() {
    let owner = Owner::new();
    let sibling = device_auth_public_key();
    let observed = owner.baseline(&[(1, owner.own, false), (4, sibling, false)]);
    let lower = owner.list(2, &[(1, owner.own, false), (2, sibling, false)]);
    verification_count::take();
    let transition = owner.observe(&lower, &observed);
    assert_eq!(verification_count::take(), ONE_DUAL_VERIFY);
    assert_eq!(transition.notices(), []);
    assert!(!transition.changes_nothing());
    assert_eq!(
        transition.observed().status(&sibling),
        Some((device(2), ObservedKeyState::Listed))
    );
    let observed = transition.observed().clone();
    assert_free_replay(&owner, &lower, &observed, "replay");
    let higher = owner.list(3, &[(1, owner.own, false), (3, sibling, false)]);
    assert_free_replay(&owner, &higher, &observed, "a higher id");
}

#[test]
fn a_baseline_sets_no_displacement_mark_and_the_next_displacing_list_raises_it() {
    let owner = Owner::new();
    let larger = key_ordered(&owner.own, true);
    let places = [(1, owner.own, false), (1, larger, false)];
    let observed = owner.recovered(&places);
    // No mark at the baseline, for any key or id.
    assert!(observed.marks().keys.is_empty());
    assert!(observed.marks().own_key_ids.is_empty());
    let next = owner.list(2, &places);
    verification_count::take();
    let transition = owner.observe(&next, &observed);
    assert_eq!(verification_count::take(), ONE_DUAL_VERIFY);
    assert_eq!(
        raised(&transition),
        vec![about(ThisDeviceDisplaced, 1, larger)]
    );
    assert_free_replay(&owner, &next, transition.observed(), "replay");
}
