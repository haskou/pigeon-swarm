// SPDX-License-Identifier: AGPL-3.0-only
//! The race of the key lookup ("Race A"). Each test makes the
//! window real: a collaborator that the store asks before its lock performs the
//! other half of the race when it answers, so the store reaches its transaction
//! with an authorization that is no longer true.

use crate::records::fixtures::doc_with_pq_key_of;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::signature_gate::Slot;
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;

use super::RecordStoreError;
use super::bundle::BundlePurge;
use super::bundle::test_support::{Device, Node, set_of, store_doc_past_the_checks};
use super::device_list::{
    AccountKeyLookup, DeviceListStore as _, PublishOutcome, SqliteDeviceListStore,
};
use super::identity_doc::{IdentityDocStore as _, SqliteIdentityDocStore};
use super::profile::{ProfileStore as _, SqliteProfileStore};
use super::versioned::RecordPublishOutcome;

/// The key lookup of a node whose account is removed and created again with
/// another ML-DSA key right after the lookup answered with the old keys: the
/// window between the lookup and the lock of a write. No publication can store
/// another ML-DSA key under the account (`AccountId` v2 hashes both keys, spec
/// section 3.13.7), so the new row is written past the checks: the re-check
/// under the lock stays as defence in depth.
struct ReplacesTheAccountAfterLookup {
    docs: Arc<SqliteIdentityDocStore>,
    replacement: Vec<u8>,
    replaced: AtomicBool,
}

impl ReplacesTheAccountAfterLookup {
    fn new(docs: Arc<SqliteIdentityDocStore>, replacement: Vec<u8>) -> Arc<Self> {
        Arc::new(Self {
            docs,
            replacement,
            replaced: AtomicBool::new(false),
        })
    }
}

impl AccountKeyLookup for ReplacesTheAccountAfterLookup {
    fn account_keys(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        slot: &mut Slot<'_>,
    ) -> Result<Option<AccountKeys>, RecordStoreError> {
        let keys = self.docs.account_keys(account_id, slot)?;
        if !self.replaced.swap(true, Ordering::SeqCst) {
            let _ = self.docs.remove_account(account_id)?;
            store_doc_past_the_checks(&self.docs, account_id, &self.replacement);
        }
        Ok(keys)
    }
}

/// Alice's account as the race leaves it: created again with Bob's ML-DSA key.
fn alice_recreated(node: &Node) -> (Arc<ReplacesTheAccountAfterLookup>, Vec<u8>) {
    let replacement = doc_with_pq_key_of(&node.alice, &node.bob, 1);
    (
        ReplacesTheAccountAfterLookup::new(node.docs.clone(), replacement.clone()),
        replacement,
    )
}

#[test]
fn a_device_list_verified_under_replaced_keys_is_refused_and_not_stored() {
    let node = Node::new();
    let (lookup, replacement) = alice_recreated(&node);
    let racing =
        SqliteDeviceListStore::open(&node.path, lookup, Arc::new(BundlePurge), node.gate.clone())
            .unwrap();
    let list = node.alice.device_list(1, &set_of(&[&Device::new(1)]));

    let outcome = racing.publish(&list).unwrap();

    assert_eq!(
        node.docs
            .fetch(&node.alice.account_id_bytes())
            .unwrap()
            .as_deref(),
        Some(replacement.as_slice()),
        "the race happened: the account was created again"
    );
    assert_eq!(
        outcome,
        PublishOutcome::Invalid(RecordError::PinnedKeyChanged)
    );
    assert_eq!(node.rows("device_lists", &node.alice), 0);
}

#[test]
fn a_profile_verified_under_replaced_keys_is_refused_and_not_stored() {
    let node = Node::new();
    let (lookup, replacement) = alice_recreated(&node);
    let racing = SqliteProfileStore::open(&node.path, lookup, node.gate.clone()).unwrap();

    let outcome = racing.publish(&node.alice.profile(1, "Alice")).unwrap();

    assert_eq!(
        node.docs
            .fetch(&node.alice.account_id_bytes())
            .unwrap()
            .as_deref(),
        Some(replacement.as_slice()),
        "the race happened: the account was created again"
    );
    assert_eq!(
        outcome,
        RecordPublishOutcome::Invalid(RecordError::PinnedKeyChanged)
    );
    assert_eq!(node.rows("profiles", &node.alice), 0);
}

#[test]
fn a_device_list_for_an_account_removed_before_the_lock_is_unknown_account() {
    let node = Node::new();
    let lookup = Arc::new(RemovesTheAccountAfterLookup(node.docs.clone()));
    let racing =
        SqliteDeviceListStore::open(&node.path, lookup, Arc::new(BundlePurge), node.gate.clone())
            .unwrap();

    let outcome = racing
        .publish(&node.alice.device_list(1, &set_of(&[&Device::new(1)])))
        .unwrap();

    assert_eq!(outcome, PublishOutcome::UnknownAccount);
    assert_eq!(node.rows("device_lists", &node.alice), 0);
}

#[test]
fn a_profile_for_an_account_removed_before_the_lock_is_unknown_account() {
    let node = Node::new();
    let lookup = Arc::new(RemovesTheAccountAfterLookup(node.docs.clone()));
    let racing = SqliteProfileStore::open(&node.path, lookup, node.gate.clone()).unwrap();

    let outcome = racing.publish(&node.alice.profile(1, "Alice")).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::UnknownAccount);
    assert_eq!(node.rows("profiles", &node.alice), 0);
}

/// The key lookup of a node whose account is removed right after it answered.
struct RemovesTheAccountAfterLookup(Arc<SqliteIdentityDocStore>);

impl AccountKeyLookup for RemovesTheAccountAfterLookup {
    fn account_keys(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        slot: &mut Slot<'_>,
    ) -> Result<Option<AccountKeys>, RecordStoreError> {
        let keys = self.0.account_keys(account_id, slot)?;
        let _ = self.0.remove_account(account_id)?;
        Ok(keys)
    }
}
