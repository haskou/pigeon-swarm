// SPDX-License-Identifier: AGPL-3.0-only
//! ADR 0014 sections 2.4 and 2.13: whose document is accepted (the account
//! binding and the ML-DSA pin), and the `AccountKeyLookup` the other stores
//! rely on.

use pigeon_crypto::error::RecordError;

use super::IdentityDocStore as _;
use crate::records::delete_guard;
use crate::records::device_list::AccountKeyLookup as _;
use crate::records::fixtures::{Directory, account_id_of, doc_claiming};
use crate::records::{RecordPublishOutcome, RecordStoreError};

#[test]
fn a_document_signed_by_another_identity_cannot_take_over_a_stored_account() {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &[])).unwrap();
    let takeover = doc_claiming(&node.bob.doc(9, &[]), &account_id_of(&node.alice));

    let outcome = node.docs.publish(&takeover).unwrap();

    assert_eq!(
        outcome,
        RecordPublishOutcome::Invalid(RecordError::WrongAccount)
    );
    assert_eq!(
        node.docs.account_keys(&node.alice.account_bytes()).unwrap(),
        Some(node.alice.keys())
    );
}

#[test]
fn a_document_whose_account_id_is_not_the_hash_of_its_key_is_invalid() {
    let node = Directory::new();
    let claiming_bob = doc_claiming(&node.alice.doc(1, &[]), &account_id_of(&node.bob));

    let outcome = node.docs.publish(&claiming_bob).unwrap();

    assert_eq!(
        outcome,
        RecordPublishOutcome::Invalid(RecordError::WrongAccount)
    );
    assert_eq!(node.docs.fetch(&node.bob.account_bytes()).unwrap(), None);
    assert_eq!(node.docs.fetch(&node.alice.account_bytes()).unwrap(), None);
}

#[test]
fn a_higher_version_with_another_post_quantum_key_is_refused_as_a_changed_pin() {
    let node = Directory::new();
    let first = node.alice.doc(1, &["public"]);
    let _ = node.docs.publish(&first).unwrap();
    let swapped = node.alice.doc_with_pq_key_of(&node.bob, 2);

    let outcome = node.docs.publish(&swapped).unwrap();

    assert_eq!(
        outcome,
        RecordPublishOutcome::Invalid(RecordError::PinnedKeyChanged)
    );
    assert_eq!(
        node.docs.fetch(&node.alice.account_bytes()).unwrap(),
        Some(first)
    );
    assert_eq!(
        node.docs.account_keys(&node.alice.account_bytes()).unwrap(),
        Some(node.alice.keys())
    );
}

#[test]
fn the_pin_holds_for_a_handle_that_has_not_cached_the_keys() {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &[])).unwrap();
    let restarted = node.another_docs_handle();

    let outcome = restarted
        .publish(&node.alice.doc_with_pq_key_of(&node.bob, 2))
        .unwrap();

    assert_eq!(
        outcome,
        RecordPublishOutcome::Invalid(RecordError::PinnedKeyChanged)
    );
}

#[test]
fn the_lookup_has_no_keys_before_the_first_document() {
    let node = Directory::new();

    assert_eq!(
        node.docs.account_keys(&node.alice.account_bytes()).unwrap(),
        None
    );
}

#[test]
fn the_lookup_gives_the_keys_of_the_stored_document_to_a_cold_handle() {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &[])).unwrap();

    let restarted = node.another_docs_handle();

    assert_eq!(
        restarted.account_keys(&node.alice.account_bytes()).unwrap(),
        Some(node.alice.keys())
    );
    assert_eq!(
        restarted.account_keys(&node.bob.account_bytes()).unwrap(),
        None
    );
}

#[test]
fn a_stored_document_that_does_not_decode_is_an_error_not_missing_keys() {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &[])).unwrap();
    node.raw()
        .execute("UPDATE identity_docs SET record = x'00'", [])
        .unwrap();
    let restarted = node.another_docs_handle();

    assert!(matches!(
        restarted.account_keys(&node.alice.account_bytes()),
        Err(RecordStoreError::CorruptRecord)
    ));
    assert!(matches!(
        restarted.publish(&node.alice.doc(2, &[])),
        Err(RecordStoreError::CorruptRecord)
    ));
}

#[test]
fn a_stored_document_with_a_corrupted_signature_gives_no_keys() {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &[])).unwrap();
    let damaged = crate::records::fixtures::doc_with_bad_signature(
        &node.alice.doc(1, &[]),
        crate::records::fixtures::Signature::Classical,
    );
    node.raw()
        .execute("UPDATE identity_docs SET record = ?1", [damaged])
        .unwrap();
    let restarted = node.another_docs_handle();

    assert!(matches!(
        restarted.account_keys(&node.alice.account_bytes()),
        Err(RecordStoreError::CorruptRecord)
    ));
}

#[test]
fn a_stored_document_filed_under_another_account_is_an_error() {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &[])).unwrap();
    // Filing a document under another key is a re-keying, which only a helper
    // may do; the test models the corruption with one.
    let mut connection = node.raw();
    let transaction = connection.transaction().unwrap();
    delete_guard::with_deletes(&transaction, || {
        transaction.execute(
            "UPDATE identity_docs SET account_id = ?1",
            [node.bob.account_bytes().as_slice()],
        )?;
        Ok(())
    })
    .unwrap();
    transaction.commit().unwrap();
    let restarted = node.another_docs_handle();

    assert!(matches!(
        restarted.account_keys(&node.bob.account_bytes()),
        Err(RecordStoreError::CorruptRecord)
    ));
}
