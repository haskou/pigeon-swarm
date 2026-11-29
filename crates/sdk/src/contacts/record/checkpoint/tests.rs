// SPDX-License-Identifier: AGPL-3.0-only
//! The checkpoint a contact record holds: taken from the joined list, handed to
//! the rebuild, and a load refused when the rebuilt list carries another one.
//! The lists are really signed.

use pigeon_crypto::{
    device::DeviceId,
    device_auth::DeviceAuthKey,
    mothers::{self, Account},
};

use super::super::revoked::{reload, revoked_set};
use super::*;
use crate::test_signing::{checkpoint_list, live, tombstone};

fn new_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// A list at version 20 with the floor 15 (count 1): `listed` under id 1 at
/// v16, `revoked` under id 2 at v17, `other` under id 3 at v18.
struct Compacted {
    list: VerifiedDeviceList,
    revoked: DeviceAuthPublicKey,
    other: DeviceAuthPublicKey,
}

fn compacted() -> Compacted {
    let account = Account::of(mothers::provisioning_a());
    let (listed, revoked, other) = (new_key(), new_key(), new_key());
    let bytes = checkpoint_list(
        account.identity(),
        account.identity_pq(),
        20,
        (15, 1),
        &[
            live(1, listed, 16),
            tombstone(2, revoked, 17),
            live(3, other, 18),
        ],
    );
    let list = VerifiedDeviceList::verify(&bytes, account.keys(), None).unwrap();
    Compacted {
        list,
        revoked,
        other,
    }
}

#[test]
fn the_checkpoint_of_a_joined_list_is_its_floor_its_count_and_the_added_at_of_each_stored_key() {
    let case = compacted();

    let checkpoint = JoinedCheckpoint::of(&case.list, [&case.revoked, &case.other]).unwrap();

    assert_eq!((checkpoint.floor, checkpoint.compacted_count), (15, 1));
    assert_eq!(checkpoint.added_at, [(case.revoked, 17), (case.other, 18)]);
    assert!(checkpoint.is_carried_by(&case.list));
}

#[test]
fn a_key_the_joined_list_does_not_hold_has_no_checkpoint() {
    let case = compacted();

    let refused = JoinedCheckpoint::of(&case.list, [&new_key()]);

    assert_eq!(refused.err(), Some(malformed()));
}

#[test]
fn a_list_with_another_floor_count_or_added_at_does_not_carry_the_checkpoint() {
    let case = compacted();
    let held = |floor, compacted_count, revoked_at| JoinedCheckpoint {
        floor,
        compacted_count,
        added_at: vec![(case.revoked, revoked_at), (case.other, 18)],
    };
    assert!(held(15, 1, 17).is_carried_by(&case.list), "control");

    assert!(!held(16, 1, 17).is_carried_by(&case.list), "floor");
    assert!(!held(15, 2, 17).is_carried_by(&case.list), "count");
    assert!(!held(15, 1, 16).is_carried_by(&case.list), "added_at");
}

#[test]
fn a_checkpoint_the_held_state_rule_refuses_does_not_reach_the_rebuild() {
    let at = |floor, compacted_count, added_at| JoinedCheckpoint {
        floor,
        compacted_count,
        added_at: vec![(new_key(), added_at)],
    };
    assert!(at(15, 1, 17).stored().is_ok(), "control");

    assert_eq!(
        at(0, 1, 17).stored().err(),
        Some(malformed()),
        "count without floor"
    );
    assert_eq!(
        at(15, 0, 17).stored().err(),
        Some(malformed()),
        "floor without count"
    );
    assert_eq!(at(15, 1, 0).stored().err(), Some(malformed()), "added_at 0");
}

#[test]
fn a_load_whose_rebuild_does_not_carry_the_stored_checkpoint_is_refused() {
    let case = compacted();
    let stored = revoked_set(&case.list).unwrap();
    assert_eq!(stored, [(DeviceId::new(2).unwrap(), case.revoked)]);
    let honest = JoinedCheckpoint::of(&case.list, [&case.revoked]).unwrap();
    assert_eq!(
        reload(case.list.clone(), &stored, None, &honest).as_ref(),
        Ok(&case.list),
        "control"
    );
    let raised = JoinedCheckpoint {
        floor: 16,
        ..JoinedCheckpoint::of(&case.list, [&case.revoked]).unwrap()
    };

    let refused = reload(case.list, &stored, None, &raised);

    assert_eq!(refused.err(), Some(malformed()));
}
