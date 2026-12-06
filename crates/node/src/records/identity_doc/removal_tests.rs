// SPDX-License-Identifier: AGPL-3.0-only
//! Removing an account removes its `IdentityDoc`,
//! its `Profile` and its `DeviceList` row (record, join and floor) in one
//! transaction, so a re-created account never inherits the old join.

use std::sync::Arc;

use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::signature_gate::Slot;
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;

use super::{IdentityDocStore as _, SqliteIdentityDocStore};
use crate::records::device_list::{
    AccountKeyLookup, DeviceListStore as _, PublishOutcome, SqliteDeviceListStore,
};
use crate::records::fixtures::{Directory, NoBundles, doc_with_pq_key_of, new_key, set_of};
use crate::records::profile::{ProfileStore as _, SqliteProfileStore};
use crate::records::verification_gate::keys_of;
use crate::records::{RecordPublishOutcome, RecordStoreError};

/// Everything Alice has on the node.
fn alice_with_everything(node: &Directory) -> pigeon_crypto::device_auth::DeviceAuthPublicKey {
    let key = new_key();
    let _ = node.docs.publish(&node.alice.doc(1, &["public"])).unwrap();
    let _ = node
        .profiles
        .publish(&node.alice.profile(1, "Alice"))
        .unwrap();
    let list = node.alice.device_list(1, &set_of(&key));
    assert_eq!(
        node.lists.publish(&list).unwrap(),
        PublishOutcome::Accepted { version: 1 }
    );
    key
}

#[test]
fn removing_an_account_removes_its_document_profile_and_device_list() {
    let node = Directory::new();
    let _ = alice_with_everything(&node);
    let alice = node.alice.account_id_bytes();

    assert!(node.docs.remove_account(&alice).unwrap());

    assert_eq!(node.docs.fetch(&alice).unwrap(), None);
    assert_eq!(node.profiles.fetch(&alice).unwrap(), None);
    assert_eq!(node.lists.fetch(&alice).unwrap(), None);
    assert_eq!(node.rows("device_lists", &alice), 0);
    assert_eq!(keys_of(&*node.docs, &alice).unwrap(), None);
}

#[test]
fn removing_an_account_that_is_not_there_says_so_and_changes_nothing() {
    let node = Directory::new();
    let _ = alice_with_everything(&node);

    assert!(
        !node
            .docs
            .remove_account(&node.bob.account_id_bytes())
            .unwrap()
    );

    assert!(
        node.docs
            .fetch(&node.alice.account_id_bytes())
            .unwrap()
            .is_some()
    );
}

#[test]
fn removing_an_account_leaves_the_other_accounts_alone() {
    let node = Directory::new();
    let _ = alice_with_everything(&node);
    let _ = node.docs.publish(&node.bob.doc(1, &[])).unwrap();
    let _ = node.profiles.publish(&node.bob.profile(1, "Bob")).unwrap();
    let _ = node
        .lists
        .publish(&node.bob.device_list(1, &set_of(&new_key())))
        .unwrap();

    let _ = node
        .docs
        .remove_account(&node.alice.account_id_bytes())
        .unwrap();

    let bob = node.bob.account_id_bytes();
    assert!(node.docs.fetch(&bob).unwrap().is_some());
    assert!(node.profiles.fetch(&bob).unwrap().is_some());
    assert!(node.lists.fetch(&bob).unwrap().is_some());
    assert_eq!(
        keys_of(&*node.docs, &bob).unwrap(),
        Some(node.bob.keys().clone())
    );
}

#[test]
fn a_re_created_account_starts_without_the_old_floors_or_join() {
    let node = Directory::new();
    let revoked = new_key();
    let _ = node.docs.publish(&node.alice.doc(9, &[])).unwrap();
    let _ = node
        .profiles
        .publish(&node.alice.profile(9, "Alice"))
        .unwrap();
    let mut old = set_of(&revoked);
    old.revoke(&revoked).unwrap();
    let _ = node
        .lists
        .publish(&node.alice.device_list(9, &old))
        .unwrap();

    let _ = node
        .docs
        .remove_account(&node.alice.account_id_bytes())
        .unwrap();

    // Floors of 9 would answer STALE; the old join would answer CONFLICT for
    // the list that lists the once revoked key again.
    assert_eq!(
        node.docs.publish(&node.alice.doc(1, &[])).unwrap(),
        RecordPublishOutcome::Accepted { version: 1 }
    );
    assert_eq!(
        node.profiles
            .publish(&node.alice.profile(1, "Again"))
            .unwrap(),
        RecordPublishOutcome::Accepted { version: 1 }
    );
    assert_eq!(
        node.lists
            .publish(&node.alice.device_list(1, &set_of(&revoked)))
            .unwrap(),
        PublishOutcome::Accepted { version: 1 }
    );
}

/// A removal frees the account, not its keys: the `AccountId` hashes both
/// keys (spec section 3.13.7), so a re-created account can only be the one of
/// the same two keys, and another ML-DSA key names another account.
#[test]
fn a_re_created_account_cannot_take_another_post_quantum_key() {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &[])).unwrap();
    let _ = node
        .docs
        .remove_account(&node.alice.account_id_bytes())
        .unwrap();

    let outcome = node
        .docs
        .publish(&doc_with_pq_key_of(&node.alice, &node.bob, 1))
        .unwrap();

    assert_eq!(
        outcome,
        RecordPublishOutcome::Invalid(RecordError::WrongAccount)
    );
    assert_eq!(
        node.docs.publish(&node.alice.doc(1, &[])).unwrap(),
        RecordPublishOutcome::Accepted { version: 1 }
    );
}

#[test]
fn a_failure_while_removing_keeps_every_row_of_the_account() {
    let node = Directory::new();
    let _ = alice_with_everything(&node);
    let alice = node.alice.account_id_bytes();
    // The last delete of the removal cannot run: the whole removal must not
    // have taken the device list row before it.
    node.raw().execute_batch("DROP TABLE profiles;").unwrap();

    let result = node.docs.remove_account(&alice);

    assert!(matches!(result, Err(RecordStoreError::Database(_))));
    assert_eq!(node.rows("device_lists", &alice), 1);
    assert_eq!(node.rows("identity_docs", &alice), 1);
    assert!(keys_of(&*node.docs, &alice).unwrap().is_some());
}

/// The key lookup of a node whose account is removed right after the lookup
/// answered: the window between the lookup and the lock of a write.
struct RemovesAfterLookup {
    docs: Arc<SqliteIdentityDocStore>,
}

impl AccountKeyLookup for RemovesAfterLookup {
    fn account_keys(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        slot: &mut Slot<'_>,
    ) -> Result<Option<AccountKeys>, RecordStoreError> {
        let keys = self.docs.account_keys(account_id, slot)?;
        let _ = self.docs.remove_account(account_id)?;
        Ok(keys)
    }
}

#[test]
fn a_device_list_checked_just_before_its_account_was_removed_is_not_stored() {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &[])).unwrap();
    let racing = SqliteDeviceListStore::open(
        &node.path,
        Arc::new(RemovesAfterLookup {
            docs: node.docs.clone(),
        }),
        Arc::new(NoBundles),
        node.gate.clone(),
    )
    .unwrap();

    let outcome = racing
        .publish(&node.alice.device_list(1, &set_of(&new_key())))
        .unwrap();

    assert_eq!(outcome, PublishOutcome::UnknownAccount);
    assert_eq!(node.rows("device_lists", &node.alice.account_id_bytes()), 0);
}

#[test]
fn a_profile_checked_just_before_its_account_was_removed_is_not_stored() {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &[])).unwrap();
    let racing = SqliteProfileStore::open(
        &node.path,
        Arc::new(RemovesAfterLookup {
            docs: node.docs.clone(),
        }),
        node.gate.clone(),
    )
    .unwrap();

    let outcome = racing.publish(&node.alice.profile(1, "Alice")).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::UnknownAccount);
    assert_eq!(node.rows("profiles", &node.alice.account_id_bytes()), 0);
}

#[test]
fn a_profile_for_a_removed_account_is_unknown_account() {
    let node = Directory::new();
    let _ = alice_with_everything(&node);
    let _ = node
        .docs
        .remove_account(&node.alice.account_id_bytes())
        .unwrap();

    let outcome = node
        .profiles
        .publish(&node.alice.profile(2, "Late"))
        .unwrap();

    assert_eq!(outcome, RecordPublishOutcome::UnknownAccount);
    assert_eq!(
        node.lists
            .publish(&node.alice.device_list(2, &set_of(&new_key())))
            .unwrap(),
        PublishOutcome::UnknownAccount
    );
}
