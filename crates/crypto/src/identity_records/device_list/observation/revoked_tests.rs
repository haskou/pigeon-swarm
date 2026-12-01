// SPDX-License-Identifier: AGPL-3.0-only
//! The one predicate of "this key is revoked in the observed set"
//! ([`ObservedSet::is_revoked`]) and the list of the keys it holds
//! ([`ObservedSet::revoked_keys`]), with real dual-signed lists.

use super::observed_set::{ObservedKeyState, ObservedSet};
use super::tests::Owner;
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
