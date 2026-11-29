// SPDX-License-Identifier: AGPL-3.0-only
//! `InvalidJoinState` is fail-closed: a join that
//! cannot be read back refuses every write of the account, and the store never
//! rebuilds it from the latest list alone, which would forget the revocations
//! learned from stale lists and from lists refused as `CONFLICT`.

use pigeon_crypto::error::RecordError;

use super::test_support::{Fixture, device, new_key, revoking, set_of};
use super::{DeviceListStore as _, PublishOutcome};
use crate::records::RecordStoreError;

/// A node that learned K's revocation from a stale list: v6 lists K, the
/// stale v4 revoked it. The latest list alone would make K active.
fn node_that_learned_a_tombstone() -> (Fixture, pigeon_crypto::device_auth::DeviceAuthPublicKey) {
    let (first, k) = (new_key(), new_key());
    let node = Fixture::new();
    node.accept(&node.alice.device_list(6, &set_of(&[(1, &first), (2, &k)])));
    let old = node
        .alice
        .device_list(4, &revoking(set_of(&[(1, &first), (2, &k)]), &k));
    assert_eq!(node.publish(&old), PublishOutcome::Stale { current: 6 });
    (node, k)
}

/// A way to damage the stored join bytes.
type Damage = fn(&mut Vec<u8>);

fn damages() -> [(&'static str, Damage); 5] {
    [
        ("truncated", |state| {
            state.pop();
        }),
        ("extended", |state| state.push(0)),
        ("wrong format byte", |state| state[0] = 0x01),
        ("another account", |state| state[1] ^= 1),
        ("empty", Vec::clear),
    ]
}

#[test]
fn a_join_that_cannot_be_read_refuses_every_write_and_is_not_rebuilt() {
    for (name, damage) in damages() {
        let (node, k) = node_that_learned_a_tombstone();
        let served = node.served();
        let mut state = node.join_state();
        damage(&mut state);
        node.set_join_state(&state);

        let (first, other) = (new_key(), new_key());
        let writes = [
            // A higher list that would be accepted from a good join.
            node.alice.device_list(7, &set_of(&[(1, &first), (2, &k)])),
            // A stale list that would teach something.
            node.alice
                .device_list(3, &revoking(set_of(&[(1, &other)]), &other)),
            // The list that is stored: the retry is not a way around the check.
            served.clone().unwrap(),
        ];
        for write in &writes {
            assert!(
                matches!(
                    node.store.publish(write),
                    Err(RecordStoreError::CorruptJoin(RecordError::InvalidJoinState))
                ),
                "{name}"
            );
        }

        assert_eq!(node.join_state(), state, "{name}: the row was repaired");
        assert_eq!(node.served(), served, "{name}: the list moved");
    }
}

#[test]
fn a_join_that_cannot_be_read_authorizes_no_writer() {
    let (node, _) = node_that_learned_a_tombstone();
    let mut state = node.join_state();
    state.pop();
    node.set_join_state(&state);
    let account = node.alice.account_id_bytes();

    assert!(matches!(
        node.store.join(&account),
        Err(RecordStoreError::CorruptJoin(_))
    ));
    assert!(matches!(
        node.store.active_device(&account, device(1)),
        Err(RecordStoreError::CorruptJoin(_))
    ));
    // The public read does not depend on the join.
    assert!(node.served().is_some());
}

#[test]
fn restoring_the_original_join_makes_the_account_writable_again() {
    let (node, k) = node_that_learned_a_tombstone();
    let good = node.join_state();
    let mut broken = good.clone();
    broken.pop();
    node.set_join_state(&broken);
    assert!(node.store.join(&node.alice.account_id_bytes()).is_err());

    node.set_join_state(&good);

    assert!(
        !node.is_active(2, &k),
        "the learned tombstone is still there"
    );
    let first = new_key();
    let next = node
        .alice
        .device_list(7, &revoking(set_of(&[(1, &first), (2, &k)]), &k));
    assert_eq!(node.publish(&next), PublishOutcome::Accepted { version: 7 });
}

#[test]
fn a_stored_list_at_another_version_than_the_join_refuses_writes() {
    let first = new_key();
    let node = Fixture::new();
    let v1 = node.alice.device_list(1, &set_of(&[(1, &first)]));
    node.accept(&v1);
    node.accept(&node.alice.device_list(2, &set_of(&[(1, &first)])));
    node.set_record(&v1);

    let next = node.alice.device_list(3, &set_of(&[(1, &first)]));
    assert!(matches!(
        node.store.publish(&next),
        Err(RecordStoreError::InconsistentRow)
    ));
}

#[test]
fn a_stored_list_that_is_not_a_record_refuses_writes() {
    let first = new_key();
    let node = Fixture::new();
    node.accept(&node.alice.device_list(1, &set_of(&[(1, &first)])));
    node.set_record(b"not a record");

    let next = node.alice.device_list(2, &set_of(&[(1, &first)]));
    assert!(matches!(
        node.store.publish(&next),
        Err(RecordStoreError::InconsistentRow)
    ));
}
