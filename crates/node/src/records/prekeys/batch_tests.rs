// SPDX-License-Identifier: AGPL-3.0-only
//! `PublishPrekeys` (ADR 0014 sections 2.6 rules 3 to 5 and 2.9): the sequence
//! floor, the pool cap, the duplicate ids and the writer.

use pigeon_crypto::error::DirectoryError;
use pigeon_proto::directory::PrekeyBatch;

use super::PrekeyLimits;
use super::PrekeyPublishOutcome;
use crate::records::RecordStoreError;
use crate::records::bundle::test_support::{
    Device, Node, batch_for, fresh_keys, prefix, revoking, set_of, standby_and_active,
};
use crate::records::bundle::{BundleFetchOutcome, BundleStore as _};
use crate::records::refusal::Refusal;

fn node_with_device() -> (Node, Device) {
    let node = Node::new();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    (node, device)
}

fn stored(stored: u32, rejected: u32) -> PrekeyPublishOutcome {
    PrekeyPublishOutcome::Stored { stored, rejected }
}

#[test]
fn a_first_batch_stores_its_keys_in_arrival_order() {
    let (node, device) = node_with_device();
    let keys = fresh_keys(4);
    let request = node.batch(&device, 1, keys.clone());
    assert_eq!(node.store.publish_prekeys(&request).unwrap(), stored(4, 0));
    assert_eq!(
        node.pool_ids(1),
        keys.iter().map(|key| key.id).collect::<Vec<_>>()
    );
}

#[test]
fn a_batch_of_zero_keys_is_a_status_query_that_spends_a_sequence_number() {
    let (node, device) = node_with_device();
    node.fill_pool(&device, 1, 3);
    let query = node.batch(&device, 2, Vec::new());
    assert_eq!(node.store.publish_prekeys(&query).unwrap(), stored(3, 0));
    // The sequence 2 is spent.
    let below = node.batch(&device, 2, fresh_keys(1));
    assert_eq!(
        node.store.publish_prekeys(&below).unwrap(),
        PrekeyPublishOutcome::Stale { current: 2 }
    );
}

#[test]
fn a_lower_sequence_is_stale_with_the_floor_and_changes_nothing() {
    let (node, device) = node_with_device();
    node.fill_pool(&device, 5, 2);
    let pool = node.pool_ids(1);
    let request = node.batch(&device, 4, fresh_keys(2));
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Stale { current: 5 }
    );
    assert_eq!(node.pool_ids(1), pool);
}

#[test]
fn an_equal_sequence_with_another_body_is_stale() {
    let (node, device) = node_with_device();
    node.fill_pool(&device, 5, 2);
    let request = node.batch(&device, 5, fresh_keys(2));
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Stale { current: 5 }
    );
}

#[test]
fn the_highest_sequence_has_no_successor() {
    let (node, device) = node_with_device();
    node.fill_pool(&device, u64::MAX, 1);
    let request = node.batch(&device, u64::MAX, fresh_keys(1));
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Stale { current: u64::MAX }
    );
}

#[test]
fn the_devices_own_retry_after_a_consumed_key_does_not_put_the_key_back() {
    let (node, device) = node_with_device();
    node.publish_bundle(&device, 1);
    let request = node.batch(&device, 1, fresh_keys(2));
    assert_eq!(node.store.publish_prekeys(&request).unwrap(), stored(2, 0));
    let served = Node::handed_out(&node.fetch(1, Some(prefix(1)), 0)).unwrap();
    assert_eq!(node.pool_ids(1).len(), 1);
    // The answer was lost; the device sends the same bytes again.
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Identical {
            stored: 1,
            rejected: 0
        }
    );
    assert!(!node.pool_ids(1).contains(&served));
    assert_eq!(node.pool_ids(1).len(), 1);
}

#[test]
fn the_floor_and_the_retry_survive_a_restart() {
    let (node, device) = node_with_device();
    let request = node.batch(&device, 3, fresh_keys(2));
    assert_eq!(node.store.publish_prekeys(&request).unwrap(), stored(2, 0));
    let restarted = node.restarted_store(super::super::bundle::test_support::users_limits());
    assert_eq!(
        restarted.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Identical {
            stored: 2,
            rejected: 0
        }
    );
    assert_eq!(
        restarted
            .publish_prekeys(&node.batch(&device, 2, fresh_keys(1)))
            .unwrap(),
        PrekeyPublishOutcome::Stale { current: 3 }
    );
}

#[test]
fn an_id_already_in_the_pool_or_repeated_in_the_batch_is_not_added_twice() {
    let (node, device) = node_with_device();
    let keys = fresh_keys(2);
    assert_eq!(
        node.store
            .publish_prekeys(&node.batch(&device, 1, keys.clone()))
            .unwrap(),
        stored(2, 0)
    );
    let mut next = fresh_keys(2);
    next[0].id = keys[0].id;
    let again = next[1];
    next.push(again);
    // One id is in the pool, one key is new, and the new one comes twice.
    assert_eq!(
        node.store
            .publish_prekeys(&node.batch(&device, 2, next))
            .unwrap(),
        stored(3, 2)
    );
}

#[test]
fn keys_over_the_pool_cap_are_rejected_and_nothing_is_deleted_to_make_room() {
    let limits = PrekeyLimits::new(10, 5, 200, 3).unwrap();
    let node = Node::with_limits(limits);
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    let first = fresh_keys(2);
    assert_eq!(
        node.store
            .publish_prekeys(&node.batch(&device, 1, first.clone()))
            .unwrap(),
        stored(2, 0)
    );
    assert_eq!(
        node.store
            .publish_prekeys(&node.batch(&device, 2, fresh_keys(4)))
            .unwrap(),
        stored(3, 3)
    );
    let pool = node.pool_ids(1);
    assert_eq!(pool.len(), 3);
    assert_eq!(pool[..2], [first[0].id, first[1].id]);
}

#[test]
fn a_batch_from_a_key_that_is_not_the_holder_of_the_id_fails_its_signature() {
    let node = Node::new();
    let (listed, outsider) = (Device::new(1), Device::new(1));
    node.alice_list(1, &set_of(&[&listed]));
    // The id has a holder; the signature is checked under the holder's key.
    let request = node.batch(&outsider, 1, fresh_keys(1));
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Refused(Refusal::Invalid(DirectoryError::InvalidSignature))
    );
    assert_eq!(node.pool_ids(1), Vec::<u32>::new());
}

#[test]
fn a_batch_for_a_device_id_without_a_holder_is_device_not_active() {
    let node = Node::new();
    node.alice_list(1, &set_of(&[&Device::new(1)]));
    let request = node.batch(&Device::new(2), 1, fresh_keys(1));
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Refused(Refusal::DeviceNotActive)
    );
}

#[test]
fn a_batch_from_a_revoked_key_is_device_not_active() {
    let node = Node::new();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    node.alice_list(2, &revoking(set_of(&[&device]), &device));
    let request = node.batch(&device, 1, fresh_keys(1));
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Refused(Refusal::DeviceNotActive)
    );
}

#[test]
fn a_batch_before_any_device_list_is_device_not_active() {
    let node = Node::new();
    let device = Device::new(1);
    assert_eq!(
        node.store
            .publish_prekeys(&node.batch(&device, 1, fresh_keys(1)))
            .unwrap(),
        PrekeyPublishOutcome::Refused(Refusal::DeviceNotActive)
    );
}

#[test]
fn a_batch_for_another_account_signed_by_this_accounts_device_is_refused() {
    let (node, device) = node_with_device();
    // Bob's id on the wire, signed by Alice's active device key.
    let request = batch_for(&node.peer, &node.bob, &device, 1, fresh_keys(1));
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Refused(Refusal::DeviceNotActive)
    );
}

#[test]
fn a_batch_signed_by_a_standby_key_is_invalid_and_stores_nothing() {
    let node = Node::new();
    let (standby, active, devices) = standby_and_active(1);
    node.alice_list(1, &devices);
    // A batch names no device key (ADR 0014 section 2.5): the node can only
    // verify it under the key that holds the id, and the standby key's
    // signature does not verify under it.
    let request = node.batch(&standby, 1, fresh_keys(2));
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Refused(Refusal::Invalid(DirectoryError::InvalidSignature))
    );
    assert_eq!(node.pool_ids(1), Vec::<u32>::new());
    assert_eq!(node.rows("prekey_pools", &node.alice), 0);
    // The key that holds the id is not affected.
    assert_eq!(node.fill_pool(&active, 1, 2), 2);
}

#[test]
fn a_batch_for_another_account_with_a_device_list_is_refused_and_stores_nothing() {
    let (node, device) = node_with_device();
    node.bob_list(1, &set_of(&[&Device::new(1)]));
    // Bob's id on the wire, signed by Alice's active device key: Bob's active
    // key for that id is another one.
    let request = batch_for(&node.peer, &node.bob, &device, 1, fresh_keys(1));
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Refused(Refusal::Invalid(DirectoryError::InvalidSignature))
    );
    assert_eq!(node.rows("prekey_pools", &node.bob), 0);
    assert_eq!(node.rows("one_time_prekeys", &node.bob), 0);
    assert_eq!(node.rows("one_time_prekeys", &node.alice), 0);
}

#[test]
fn a_batch_replayed_to_another_node_is_refused() {
    let (node, device) = node_with_device();
    let other_node = libp2p::PeerId::random();
    let request = batch_for(&other_node, &node.alice, &device, 1, fresh_keys(1));
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Refused(Refusal::Invalid(DirectoryError::InvalidSignature))
    );
}

#[test]
fn a_device_id_that_would_wrap_to_a_valid_one_is_refused_as_received() {
    let (node, device) = node_with_device();
    let request = node.batch(&device, 1, Vec::new());
    // `account_id` is field 1 (34 bytes), then `device_id` field 2: `10 01`.
    assert_eq!(request[34..36], [0x10, 0x01]);
    for (device_id, varint) in [(128_u32, vec![0x80, 0x01]), (257, vec![0x81, 0x02])] {
        let mut wire = request[..35].to_vec();
        wire.extend_from_slice(&varint);
        wire.extend_from_slice(&request[36..]);
        assert!(
            matches!(
                node.store.publish_prekeys(&wire).unwrap(),
                PrekeyPublishOutcome::Refused(Refusal::Invalid(DirectoryError::Encoding(_)))
            ),
            "device id {device_id}"
        );
    }
    assert!(PrekeyBatch::decode(&request).is_ok());
}

#[test]
fn a_corrupt_join_refuses_the_batch_and_stores_nothing() {
    let (node, device) = node_with_device();
    node.raw()
        .execute("UPDATE device_lists SET join_state = x'00'", [])
        .unwrap();
    let request = node.batch(&device, 1, fresh_keys(1));
    assert!(matches!(
        node.store.publish_prekeys(&request),
        Err(RecordStoreError::CorruptJoin(_))
    ));
    assert_eq!(node.pool_ids(1), Vec::<u32>::new());
}

#[test]
fn a_pool_left_by_a_key_that_is_no_longer_active_is_no_floor_and_is_cleared() {
    let node = Node::new();
    let (old, new) = (Device::new(1), Device::new(1));
    node.alice_list(1, &set_of(&[&old]));
    node.fill_pool(&old, 50, 3);
    // The purge lost a race: put the old pool back after the list changes.
    let mut devices = revoking(set_of(&[&old]), &old);
    devices.add(new.device_id(), new.public).unwrap();
    let raw = node.raw();
    raw.execute_batch(
        "CREATE TABLE saved_pools AS SELECT * FROM prekey_pools;
         CREATE TABLE saved_keys AS SELECT * FROM one_time_prekeys;",
    )
    .unwrap();
    node.alice_list(2, &devices);
    assert_eq!(node.pool_ids(1), Vec::<u32>::new());
    raw.execute_batch(
        "INSERT INTO prekey_pools SELECT * FROM saved_pools;
         INSERT INTO one_time_prekeys SELECT * FROM saved_keys;
         DROP TABLE saved_pools; DROP TABLE saved_keys;",
    )
    .unwrap();
    assert_eq!(node.pool_ids(1).len(), 3);

    // Never served to a sender, and not counted as the new holder's floor.
    node.publish_bundle(&new, 1);
    assert!(matches!(
        node.fetch(1, Some(prefix(1)), 0),
        BundleFetchOutcome::Served {
            one_time_prekey: None,
            ..
        }
    ));
    let fresh = fresh_keys(2);
    assert_eq!(
        node.store
            .publish_prekeys(&node.batch(&new, 1, fresh.clone()))
            .unwrap(),
        stored(2, 0)
    );
    assert_eq!(
        node.pool_ids(1),
        fresh.iter().map(|key| key.id).collect::<Vec<_>>()
    );
}

/// A real key whose id is `id`; the batch is signed over it as it is
/// (`batch_with_unchecked_keys`, because `sign_prekey_batch` refuses a bad id).
fn key_with_id(id: u32) -> pigeon_proto::directory::OneTimePrekey {
    let mut key = fresh_keys(1).remove(0);
    key.id = id;
    key
}

fn invalid_key() -> PrekeyPublishOutcome {
    PrekeyPublishOutcome::Refused(Refusal::Invalid(DirectoryError::InvalidKey))
}

#[test]
fn an_id_of_zero_is_invalid_and_stores_nothing() {
    let (node, device) = node_with_device();
    let request = node.batch_with_unchecked_keys(&device, 1, vec![key_with_id(0)]);
    assert_eq!(node.store.publish_prekeys(&request).unwrap(), invalid_key());
    assert_eq!(node.pool_ids(1), Vec::<u32>::new());
}

#[test]
fn an_id_above_the_24_bit_range_is_invalid_and_stores_nothing() {
    let (node, device) = node_with_device();
    let request = node.batch_with_unchecked_keys(&device, 1, vec![key_with_id(0x0100_0000)]);
    assert_eq!(node.store.publish_prekeys(&request).unwrap(), invalid_key());
    assert_eq!(node.pool_ids(1), Vec::<u32>::new());
}

#[test]
fn one_id_out_of_range_refuses_the_whole_batch_and_leaves_the_floor_alone() {
    let (node, device) = node_with_device();
    let request =
        node.batch_with_unchecked_keys(&device, 1, vec![key_with_id(5), key_with_id(0x0100_0000)]);
    assert_eq!(node.store.publish_prekeys(&request).unwrap(), invalid_key());
    assert_eq!(node.pool_ids(1), Vec::<u32>::new());
    // The refused batch spent no sequence number.
    assert_eq!(node.fill_pool(&device, 1, 1), 1);
}

#[test]
fn the_lowest_and_the_highest_id_of_the_range_are_stored() {
    let (node, device) = node_with_device();
    let request = node.batch(&device, 1, vec![key_with_id(1), key_with_id(0x00FF_FFFF)]);
    assert_eq!(node.store.publish_prekeys(&request).unwrap(), stored(2, 0));
    let mut ids = node.pool_ids(1);
    ids.sort_unstable();
    assert_eq!(ids, vec![1, 0x00FF_FFFF]);
}

#[test]
fn a_stale_batch_with_a_bad_id_is_stale_not_invalid() {
    // The floor decides before any id is read (ADR 0014 section 2.5).
    let (node, device) = node_with_device();
    node.fill_pool(&device, 5, 2);
    let pool = node.pool_ids(1);
    let request = node.batch_with_unchecked_keys(&device, 4, vec![key_with_id(0)]);
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Stale { current: 5 }
    );
    assert_eq!(node.pool_ids(1), pool);
}
