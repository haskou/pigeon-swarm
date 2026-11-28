// SPDX-License-Identifier: AGPL-3.0-only
//! The races of the writer authorization of bundles and prekey batches. The authorization
//! is asked before the store's transaction; each test makes the window real: the
//! `DeviceListStore` that authorizes the writer lets the other half of the race
//! happen when it answers, so the store reaches its transaction with an
//! authorization that is no longer true.

use std::sync::{Arc, Mutex};

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::identity_records::device_join::DeviceListJoin;
use pigeon_crypto::identity_records::device_list::{DeviceSet, RemoteDevice};
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;

use super::RecordStoreError;
use super::bundle::test_support::{
    Device, Node, batch_for, bundle_bytes, fresh_keys, revoking, set_of, standby_and_active,
    store_doc_past_the_checks, users_limits,
};
use super::bundle::{BundlePublishOutcome, BundleStore as _, SqliteBundleStore};
use super::device_list::{DeviceListStore, PublishOutcome, SqliteDeviceListStore};
use super::identity_doc::IdentityDocStore as _;
use super::prekeys::PrekeyPublishOutcome;
use super::refusal::Refusal;
use crate::records::fixtures::doc_with_pq_key_of;
use crate::store::lock;

/// A `DeviceListStore` that tells the writer who the active holder is and then,
/// once, lets `between` happen before the answer reaches the bundle store: the
/// window between the authorization and the lock of a write.
struct ChangesTheHolderAfterAuthorizing {
    lists: Arc<SqliteDeviceListStore>,
    between: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl DeviceListStore for ChangesTheHolderAfterAuthorizing {
    fn publish(&self, record: &[u8]) -> Result<PublishOutcome, RecordStoreError> {
        self.lists.publish(record)
    }

    fn fetch(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<Option<Vec<u8>>, RecordStoreError> {
        self.lists.fetch(account_id)
    }

    fn join(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<Option<DeviceListJoin>, RecordStoreError> {
        self.lists.join(account_id)
    }

    fn active_device(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        device_id: DeviceId,
    ) -> Result<Option<RemoteDevice>, RecordStoreError> {
        let device = self.lists.active_device(account_id, device_id)?;
        if let Some(between) = lock(&self.between).take() {
            between();
        }
        Ok(device)
    }
}

/// Alice's device `old` holds id 2 and has written; the list that revokes it
/// and gives id 2 to `new` is published, and `new` writes, in the window.
struct HolderChange {
    node: Node,
    old: Device,
    new: Device,
    /// The list that revokes `old` and lists `new` at the same id.
    handover: Vec<u8>,
    /// The bundle store that sees the writes of the new holder.
    new_holders_store: Arc<SqliteBundleStore>,
}

impl HolderChange {
    fn new() -> Self {
        let node = Node::new();
        let (first, old, new) = (Device::new(1), Device::new(2), Device::new(2));
        node.alice_list(1, &set_of(&[&first, &old]));
        let mut after = revoking(set_of(&[&first, &old]), &old);
        after.add(new.device_id(), new.public).unwrap();
        let handover = node.alice_list_bytes(2, &after);
        let new_holders_store = Arc::new(node.restarted_store(users_limits()));
        Self {
            node,
            old,
            new,
            handover,
            new_holders_store,
        }
    }

    /// A bundle store whose authorization of the old key is followed by
    /// `then_the_new_holder_writes`, after the handover.
    fn racing_store(
        &self,
        then_the_new_holder_writes: impl FnOnce(&SqliteBundleStore) + Send + 'static,
    ) -> SqliteBundleStore {
        let lists = self.node.lists.clone();
        let handover = self.handover.clone();
        let holders_store = self.new_holders_store.clone();
        store_authorized_then(&self.node, move || {
            assert!(matches!(
                lists.publish(&handover).unwrap(),
                PublishOutcome::Accepted { version: 2 }
            ));
            then_the_new_holder_writes(&holders_store);
        })
    }
}

/// A bundle store on `node`'s file whose authority tells the writer who the
/// active holder is and then runs `between` before the answer is used.
fn store_authorized_then(
    node: &Node,
    between: impl FnOnce() + Send + 'static,
) -> SqliteBundleStore {
    let authority = Arc::new(ChangesTheHolderAfterAuthorizing {
        lists: node.lists.clone(),
        between: Mutex::new(Some(Box::new(between))),
    });
    SqliteBundleStore::open(
        &node.path,
        node.docs.clone(),
        authority,
        &node.peer,
        users_limits(),
        node.gate.clone(),
    )
    .unwrap()
}

/// Removes Alice's account and creates it again with Bob's ML-DSA key. No
/// publication can store that row (`AccountId` v2 hashes both keys, spec
/// section 3.13.7), so it is written past the checks: the re-check under the
/// lock stays as defence in depth.
fn recreates_alice_with_the_pq_key_of_bob(node: &Node) -> impl FnOnce() + Send + use<> {
    let docs = node.docs.clone();
    let alice = node.alice.account_id_bytes();
    let replacement = doc_with_pq_key_of(&node.alice, &node.bob, 1);
    move || {
        assert!(docs.remove_account(&alice).unwrap());
        store_doc_past_the_checks(&docs, &alice, &replacement);
    }
}

#[test]
fn a_bundle_authorized_before_a_revocation_does_not_overwrite_the_new_holders_bundle() {
    let change = HolderChange::new();
    let new_bundle = bundle_bytes(&change.node.alice, &change.new, 5);
    let racing = change.racing_store({
        let new_bundle = new_bundle.clone();
        move |holders_store| {
            assert_eq!(
                holders_store.publish_bundle(&new_bundle).unwrap(),
                BundlePublishOutcome::Accepted { version: 5 }
            );
        }
    });
    let old_bundle = bundle_bytes(&change.node.alice, &change.old, 9);

    let outcome = racing.publish_bundle(&old_bundle).unwrap();

    assert_eq!(
        outcome,
        BundlePublishOutcome::Refused(Refusal::DeviceNotActive)
    );
    assert_eq!(change.node.stored_bundle(2), Some(new_bundle));
}

#[test]
fn a_batch_authorized_before_a_revocation_does_not_replace_the_new_holders_floor() {
    let change = HolderChange::new();
    let node = &change.node;
    let new_keys = fresh_keys(3);
    let new_ids: Vec<u32> = new_keys.iter().map(|key| key.id).collect();
    let new_batch = batch_for(&node.peer, &node.alice, &change.new, 5, new_keys);
    let racing = change.racing_store({
        let new_batch = new_batch.clone();
        move |holders_store| {
            assert!(matches!(
                holders_store.publish_prekeys(&new_batch).unwrap(),
                PrekeyPublishOutcome::Stored { stored: 3, .. }
            ));
        }
    });
    let old_batch = batch_for(&node.peer, &node.alice, &change.old, 9, fresh_keys(2));

    let outcome = racing.publish_prekeys(&old_batch).unwrap();

    assert_eq!(
        outcome,
        PrekeyPublishOutcome::Refused(Refusal::DeviceNotActive)
    );
    let mut pool = node.pool_ids(2);
    pool.sort_unstable();
    let mut expected = new_ids;
    expected.sort_unstable();
    assert_eq!(pool, expected, "the new holder's pool is untouched");
    // The floor is the new holder's: its own sequence 5 is still the identical
    // retry, and a sequence below it is still stale.
    let retry = holders_retry(&change, &new_batch);
    assert!(matches!(
        retry,
        PrekeyPublishOutcome::Identical {
            stored: 3,
            rejected: 0
        }
    ));
}

fn holders_retry(change: &HolderChange, batch: &[u8]) -> PrekeyPublishOutcome {
    change.new_holders_store.publish_prekeys(batch).unwrap()
}

#[test]
fn a_bundle_for_an_account_removed_after_the_authorization_is_unknown_account() {
    let node = Node::new();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    let docs = node.docs.clone();
    let alice = node.alice.account_id_bytes();
    let racing = store_authorized_then(&node, move || {
        assert!(docs.remove_account(&alice).unwrap());
    });

    let outcome = racing
        .publish_bundle(&bundle_bytes(&node.alice, &device, 1))
        .unwrap();

    assert_eq!(
        outcome,
        BundlePublishOutcome::Refused(Refusal::UnknownAccount)
    );
    assert_eq!(node.stored_bundle(1), None);
}

#[test]
fn a_batch_for_an_account_removed_after_the_authorization_is_unknown_account() {
    let node = Node::new();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    let docs = node.docs.clone();
    let alice = node.alice.account_id_bytes();
    let racing = store_authorized_then(&node, move || {
        assert!(docs.remove_account(&alice).unwrap());
    });

    let batch = node.batch(&device, 1, fresh_keys(2));
    let outcome = racing.publish_prekeys(&batch).unwrap();

    assert_eq!(
        outcome,
        PrekeyPublishOutcome::Refused(Refusal::UnknownAccount)
    );
    assert_eq!(node.pool_ids(1), Vec::<u32>::new());
}

#[test]
fn a_bundle_checked_under_keys_replaced_after_the_authorization_is_refused() {
    let node = Node::new();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    let racing = store_authorized_then(&node, recreates_alice_with_the_pq_key_of_bob(&node));

    let outcome = racing
        .publish_bundle(&bundle_bytes(&node.alice, &device, 1))
        .unwrap();

    assert_eq!(
        outcome,
        BundlePublishOutcome::Refused(Refusal::Invalid(
            pigeon_crypto::error::DirectoryError::InvalidSignature
        ))
    );
    assert_eq!(node.stored_bundle(1), None);
}

#[test]
fn a_batch_checked_under_keys_replaced_after_the_authorization_is_refused() {
    let node = Node::new();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    let racing = store_authorized_then(&node, recreates_alice_with_the_pq_key_of_bob(&node));

    let batch = node.batch(&device, 1, fresh_keys(2));
    let outcome = racing.publish_prekeys(&batch).unwrap();

    assert_eq!(
        outcome,
        PrekeyPublishOutcome::Refused(Refusal::Invalid(
            pigeon_crypto::error::DirectoryError::InvalidSignature
        ))
    );
    assert_eq!(node.pool_ids(1), Vec::<u32>::new());
}

/// Alice's `kept` (id 1) published bundle 7 and batch 4. `standby_and_active`
/// gives the key that a larger key pushes to standby, and the larger key.
fn alice_with_a_key_that_can_be_pushed_to_standby() -> (Node, Device, Device, DeviceSet) {
    let (standby, active, both) = standby_and_active(1);
    let node = Node::new();
    node.alice_list(1, &set_of(&[&standby]));
    node.publish_bundle(&standby, 7);
    node.fill_pool(&standby, 4, 2);
    (node, standby, active, both)
}

/// The race of a purge: the key is authorized, then a list makes it standby
/// (the purge deletes its bytes and keys) and another list makes it the holder
/// again, and only then does the write reach its transaction.
fn standby_and_active_again_after_authorizing(
    node: &Node,
    active: &Device,
    both: &DeviceSet,
) -> impl FnOnce() + Send + use<> {
    let lists = node.lists.clone();
    let standby_list = node.alice_list_bytes(2, both);
    let active_again_list = node.alice_list_bytes(3, &revoking(both.clone(), active));
    move || {
        for list in [standby_list, active_again_list] {
            assert!(matches!(
                lists.publish(&list).unwrap(),
                PublishOutcome::Accepted { .. }
            ));
        }
    }
}

#[test]
fn a_bundle_authorized_before_a_purge_and_a_return_to_active_meets_the_kept_floor() {
    let (node, standby, active, both) = alice_with_a_key_that_can_be_pushed_to_standby();
    let racing = store_authorized_then(
        &node,
        standby_and_active_again_after_authorizing(&node, &active, &both),
    );

    let outcome = racing
        .publish_bundle(&bundle_bytes(&node.alice, &standby, 5))
        .unwrap();

    assert_eq!(outcome, BundlePublishOutcome::Stale { current: 7 });
    assert_eq!(node.stored_bundle(1), None, "the purge deleted the bytes");
}

#[test]
fn a_batch_authorized_before_a_purge_and_a_return_to_active_meets_the_kept_floor() {
    let (node, standby, active, both) = alice_with_a_key_that_can_be_pushed_to_standby();
    let racing = store_authorized_then(
        &node,
        standby_and_active_again_after_authorizing(&node, &active, &both),
    );

    let outcome = racing
        .publish_prekeys(&node.batch(&standby, 3, fresh_keys(1)))
        .unwrap();

    assert_eq!(outcome, PrekeyPublishOutcome::Stale { current: 4 });
    assert_eq!(node.pool_ids(1), Vec::<u32>::new());
}

#[test]
fn a_bundle_authorized_before_a_higher_version_was_stored_is_stale_and_the_floor_stays() {
    let node = Node::new();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    node.publish_bundle(&device, 1);
    let other_store = Arc::new(node.restarted_store(users_limits()));
    let higher = bundle_bytes(&node.alice, &device, 9);
    let racing = store_authorized_then(&node, {
        let higher = higher.clone();
        move || {
            assert_eq!(
                other_store.publish_bundle(&higher).unwrap(),
                BundlePublishOutcome::Accepted { version: 9 }
            );
        }
    });

    let outcome = racing
        .publish_bundle(&bundle_bytes(&node.alice, &device, 5))
        .unwrap();

    assert_eq!(outcome, BundlePublishOutcome::Stale { current: 9 });
    assert_eq!(node.stored_bundle(1), Some(higher));
}

#[test]
fn a_batch_authorized_before_a_higher_sequence_was_stored_is_stale_and_the_floor_stays() {
    let node = Node::new();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    node.fill_pool(&device, 1, 1);
    let other_store = Arc::new(node.restarted_store(users_limits()));
    let higher = node.batch(&device, 9, fresh_keys(2));
    let racing = store_authorized_then(&node, {
        let higher = higher.clone();
        move || {
            assert!(matches!(
                other_store.publish_prekeys(&higher).unwrap(),
                PrekeyPublishOutcome::Stored { .. }
            ));
        }
    });

    let outcome = racing
        .publish_prekeys(&node.batch(&device, 5, fresh_keys(1)))
        .unwrap();

    assert_eq!(outcome, PrekeyPublishOutcome::Stale { current: 9 });
    assert_eq!(node.pool_ids(1).len(), 3, "the stale batch added nothing");
}

#[test]
fn concurrent_writers_of_one_key_never_lower_its_floor() {
    let node = Node::new();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    let bundles: Vec<Vec<u8>> = (1..=8)
        .map(|version| bundle_bytes(&node.alice, &device, version))
        .collect();
    let batches: Vec<Vec<u8>> = (1..=8)
        .map(|sequence| node.batch(&device, sequence, fresh_keys(1)))
        .collect();
    let stores: Vec<SqliteBundleStore> = (0..4)
        .map(|_| node.restarted_store(users_limits()))
        .collect();

    std::thread::scope(|scope| {
        for (index, store) in stores.iter().enumerate() {
            let (bundles, batches) = (&bundles, &batches);
            scope.spawn(move || {
                // Each thread writes the eight in its own order, high ones last
                // for some and first for others.
                for step in 0..8 {
                    let position = if index % 2 == 0 { step } else { 7 - step };
                    let bundle = store.publish_bundle(&bundles[position]).unwrap();
                    let batch = store.publish_prekeys(&batches[position]).unwrap();
                    assert!(!matches!(bundle, BundlePublishOutcome::Refused(_)));
                    assert!(!matches!(batch, PrekeyPublishOutcome::Refused(_)));
                }
            });
        }
    });

    let (version, sequence): (Vec<u8>, Vec<u8>) = node
        .raw()
        .query_row(
            "SELECT bundle_version, batch_sequence FROM device_floors",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(version, 8_u64.to_be_bytes());
    assert_eq!(sequence, 8_u64.to_be_bytes());
    assert_eq!(node.stored_bundle(1), Some(bundles[7].clone()));
}
