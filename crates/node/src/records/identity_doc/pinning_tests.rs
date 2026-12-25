// SPDX-License-Identifier: AGPL-3.0-only
//! ADR 0014 sections 2.4 and 2.13: whose document is accepted (the account
//! binding of both keys, spec section 3.13.7, and the ML-DSA pin), and the
//! `AccountKeyLookup` the other stores rely on.

use pigeon_crypto::error::RecordError;
use pigeon_crypto::work_count;

use super::IdentityDocStore as _;
use crate::records::delete_guard;
use crate::records::fixtures::{
    Directory, account_id_of, closed_admission, doc_claiming, doc_with_pq_key_of,
};
use crate::records::gate_tests::support::{Saturated, gate_of};
use crate::records::verification_gate::keys_of;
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
        keys_of(&*node.docs, &node.alice.account_id_bytes()).unwrap(),
        Some(node.alice.keys().clone())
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
    assert_eq!(node.docs.fetch(&node.bob.account_id_bytes()).unwrap(), None);
    assert_eq!(
        node.docs.fetch(&node.alice.account_id_bytes()).unwrap(),
        None
    );
}

/// F6 mode (a), the first-store attack: the victim's real classical key with
/// a foreign ML-DSA-87 key, dual-signed under the victim's `AccountId`. Its two
/// keys hash to another account, so the node pins nothing, and the victim's
/// real document is still the first one it stores.
#[test]
fn a_first_stored_doc_with_the_victims_classical_key_and_a_foreign_pq_key_is_refused() {
    let node = Directory::new();
    let forged = doc_with_pq_key_of(&node.alice, &node.bob, 1);

    let outcome = node.docs.publish(&forged).unwrap();

    assert_eq!(
        outcome,
        RecordPublishOutcome::Invalid(RecordError::WrongAccount)
    );
    assert_eq!(
        node.docs.fetch(&node.alice.account_id_bytes()).unwrap(),
        None
    );
    assert_eq!(
        keys_of(&*node.docs, &node.alice.account_id_bytes()).unwrap(),
        None
    );
    let real = node.alice.doc(1, &[]);
    assert_eq!(
        node.docs.publish(&real).unwrap(),
        RecordPublishOutcome::Accepted { version: 1 }
    );
    assert_eq!(
        keys_of(&*node.docs, &node.alice.account_id_bytes()).unwrap(),
        Some(node.alice.keys().clone())
    );
}

/// The account check needs no signature (ADR 0014 section 2.5): with every
/// permit and waiting place of the gate held, the forged document is still
/// answered `WrongAccount`, not dropped as busy, so it never asked the gate
/// for a slot, and no signature was checked.
#[test]
fn a_doc_whose_keys_do_not_hash_to_its_account_takes_no_signature_slot() {
    let gate = gate_of(1, 1);
    let node = Directory::with_gate(closed_admission("public"), gate.clone());
    let _ = node.docs.publish(&node.alice.doc(1, &[])).unwrap();
    let forged = doc_with_pq_key_of(&node.alice, &node.bob, 2);
    let _saturated = Saturated::of(
        &gate,
        1,
        1,
        node.alice.keys(),
        &node.alice.profile(1, "holder"),
    );
    work_count::reset();

    let outcome = node.docs.publish(&forged);

    let counts = work_count::take();
    assert!(matches!(
        outcome,
        Ok(RecordPublishOutcome::Invalid(RecordError::WrongAccount))
    ));
    assert_eq!(
        (
            counts.classical_signature_checks,
            counts.post_quantum_signature_checks
        ),
        (0, 0)
    );
}

#[test]
fn a_higher_version_with_another_post_quantum_key_names_another_account_and_is_refused() {
    let node = Directory::new();
    let first = node.alice.doc(1, &["public"]);
    let _ = node.docs.publish(&first).unwrap();
    let swapped = doc_with_pq_key_of(&node.alice, &node.bob, 2);

    let outcome = node.docs.publish(&swapped).unwrap();

    assert_eq!(
        outcome,
        RecordPublishOutcome::Invalid(RecordError::WrongAccount)
    );
    assert_eq!(
        node.docs.fetch(&node.alice.account_id_bytes()).unwrap(),
        Some(first)
    );
    assert_eq!(
        keys_of(&*node.docs, &node.alice.account_id_bytes()).unwrap(),
        Some(node.alice.keys().clone())
    );
}

/// The pin is read from the stored row, not from the key cache: a row that
/// pins another ML-DSA key (one no publication can store, since that key names
/// another account) refuses the real document on a cold handle before any
/// signature, the stored one's included.
#[test]
fn the_pin_of_the_stored_row_holds_for_a_handle_that_has_not_cached_the_keys() {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &[])).unwrap();
    node.overwrite_stored_doc(
        &node.alice.account_id_bytes(),
        &doc_with_pq_key_of(&node.alice, &node.bob, 1),
    );
    let restarted = node.another_docs_handle();

    let outcome = restarted.publish(&node.alice.doc(2, &[])).unwrap();

    assert_eq!(
        outcome,
        RecordPublishOutcome::Invalid(RecordError::PinnedKeyChanged)
    );
}

#[test]
fn the_lookup_has_no_keys_before_the_first_document() {
    let node = Directory::new();

    assert_eq!(
        keys_of(&*node.docs, &node.alice.account_id_bytes()).unwrap(),
        None
    );
}

#[test]
fn the_lookup_gives_the_keys_of_the_stored_document_to_a_cold_handle() {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &[])).unwrap();

    let restarted = node.another_docs_handle();

    assert_eq!(
        keys_of(&restarted, &node.alice.account_id_bytes()).unwrap(),
        Some(node.alice.keys().clone())
    );
    assert_eq!(
        keys_of(&restarted, &node.bob.account_id_bytes()).unwrap(),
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
        keys_of(&restarted, &node.alice.account_id_bytes()),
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
        keys_of(&restarted, &node.alice.account_id_bytes()),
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
            [node.bob.account_id_bytes().as_slice()],
        )?;
        Ok(())
    })
    .unwrap();
    transaction.commit().unwrap();
    let restarted = node.another_docs_handle();

    assert!(matches!(
        keys_of(&restarted, &node.bob.account_id_bytes()),
        Err(RecordStoreError::CorruptRecord)
    ));
}
