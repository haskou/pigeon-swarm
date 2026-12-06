// SPDX-License-Identifier: AGPL-3.0-only
//! The one predicate of "this key is revoked in the observed set"
//! ([`ObservedSet::is_revoked`]) and the list of the keys it holds
//! ([`ObservedSet::revoked_keys`]), with real dual-signed lists.

use super::observed_set::{ObservedKeyState, ObservedSet};
use super::tests::Owner;
use crate::account::ACCOUNT_ID_LEN;
use crate::device_auth::DeviceAuthPublicKey;
use crate::mothers::device_auth_public_key;

/// The observed set of an owner that listed itself, a sibling and a standby
/// key, after a list that revoked the sibling.
struct Revoking {
    owner: Owner,
    revoked: DeviceAuthPublicKey,
    listed: DeviceAuthPublicKey,
    observed: ObservedSet,
}

impl Revoking {
    fn new() -> Self {
        let owner = Owner::new();
        let revoked = device_auth_public_key();
        let listed = device_auth_public_key();
        let baseline = owner.baseline(&[
            (1, owner.own, false),
            (2, revoked, false),
            (3, listed, false),
        ]);
        let list = owner.list(
            2,
            &[
                (1, owner.own, false),
                (2, revoked, true),
                (3, listed, false),
            ],
        );
        let observed = owner.observe(&list, &baseline).observed().clone();
        Self {
            owner,
            revoked,
            listed,
            observed,
        }
    }
}

#[test]
fn a_key_the_set_holds_as_revoked_is_revoked() {
    let scene = Revoking::new();
    assert!(scene.observed.is_revoked(&scene.revoked));
}

#[test]
fn a_key_the_set_holds_as_listed_is_not_revoked() {
    let scene = Revoking::new();
    assert!(!scene.observed.is_revoked(&scene.listed));
    assert!(!scene.observed.is_revoked(&scene.owner.own));
}

#[test]
fn a_key_no_observed_list_showed_is_not_revoked() {
    let scene = Revoking::new();
    assert!(!scene.observed.is_revoked(&device_auth_public_key()));
    assert!(!ObservedSet::empty(*scene.observed.account_id()).is_revoked(&scene.revoked));
}

#[test]
fn the_predicate_agrees_with_the_state_the_set_reports() {
    let scene = Revoking::new();
    for (_, key, state) in scene.observed.keys() {
        assert_eq!(
            scene.observed.is_revoked(&key),
            state == ObservedKeyState::Revoked
        );
    }
}

#[test]
fn the_revoked_keys_are_exactly_the_keys_held_as_revoked() {
    let scene = Revoking::new();
    assert_eq!(scene.observed.revoked_keys(), vec![scene.revoked]);
}

#[test]
fn a_set_that_holds_no_revoked_key_lists_none() {
    let scene = Revoking::new();
    let baseline = scene.owner.baseline(&[(1, scene.owner.own, false)]);
    assert_eq!(baseline.revoked_keys(), Vec::new());
}

/// Where the floor and the compacted count sit in the stored form, the bytes
/// before the entries, and the size and the `added_at` offset of one entry.
const FLOOR: usize = 1 + ACCOUNT_ID_LEN;
const COMPACTED: usize = FLOOR + 8;
const HEADER: usize = COMPACTED + 4 + 2;
const ENTRY: usize = 33 + 1 + 1 + 1 + 8;
const ADDED_AT: usize = 36;

/// A set under the floor 5 that holds the own key listed and a sibling revoked,
/// both first listed at or above the floor (a set never keeps a key below it
/// but the own key), read back from its stored form.
fn under_a_floor() -> (Revoking, ObservedSet) {
    let scene = Revoking::new();
    let baseline = scene
        .owner
        .baseline(&[(1, scene.owner.own, false), (2, scene.revoked, true)]);
    let mut bytes = baseline.to_bytes();
    bytes[FLOOR..FLOOR + 8].copy_from_slice(&5_u64.to_be_bytes());
    bytes[COMPACTED..COMPACTED + 4].copy_from_slice(&1_u32.to_be_bytes());
    for index in 0..2 {
        let at = HEADER + index * ENTRY + ADDED_AT;
        bytes[at..at + 8].copy_from_slice(&(5 + u64::try_from(index).unwrap()).to_be_bytes());
    }
    let set = ObservedSet::from_bytes(&bytes, scene.owner.account.keys().account_id(), None)
        .expect("a set under a floor");
    (scene, set)
}

#[test]
fn the_added_at_of_a_key_is_the_one_the_set_holds() {
    let (scene, set) = under_a_floor();
    let held: Vec<u64> = [scene.owner.own, scene.revoked]
        .iter()
        .map(|key| set.added_at(key).expect("held"))
        .collect();
    assert_eq!(held.iter().copied().min(), Some(5));
    assert_eq!(held.iter().copied().max(), Some(6));
    assert_eq!(set.added_at(&device_auth_public_key()), None);
}

#[test]
fn a_key_the_set_lacks_is_revoked_only_by_a_floor_above_its_added_at() {
    let (_, set) = under_a_floor();
    let unknown = device_auth_public_key();
    assert!(set.revokes(&unknown, 4), "below the floor");
    assert!(
        !set.revokes(&unknown, 5),
        "a floor equal to it does not count"
    );
    assert!(!set.revokes(&unknown, 6), "above the floor");
    assert!(!set.revokes(&unknown, u64::MAX), "no list signed it yet");
}

#[test]
fn a_key_the_set_holds_is_decided_by_its_state_and_never_by_the_floor() {
    let (scene, set) = under_a_floor();
    assert!(!set.revokes(&scene.owner.own, 1), "listed below the floor");
    assert!(set.revokes(&scene.revoked, 99), "revoked above the floor");
}

#[test]
fn a_set_with_no_floor_revokes_only_what_it_holds_as_revoked() {
    let scene = Revoking::new();
    assert!(scene.observed.revokes(&scene.revoked, 1));
    assert!(!scene.observed.revokes(&scene.listed, 1));
    assert!(!scene.observed.revokes(&device_auth_public_key(), 1));
}
