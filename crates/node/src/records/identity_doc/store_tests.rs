// SPDX-License-Identifier: AGPL-3.0-only
//! ADR 0014 sections 2.4, 2.5, 2.9 and 2.13 for the `IdentityDoc`: what is
//! stored and served, the floor, and the refusals that teach nothing.

use pigeon_crypto::error::RecordError;
use pigeon_proto::identity_records::{MAX_RECORD_BYTES, RecordEncodingError};

use super::IdentityDocStore as _;
use crate::records::RecordPublishOutcome;
use crate::records::fixtures::{Directory, Signature, doc_with_bad_signature};

#[test]
fn the_first_document_is_stored_and_served_unchanged() {
    let node = Directory::new();
    let doc = node.alice.doc(1, &["public"]);

    let outcome = node.docs.publish(&doc).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Accepted { version: 1 });
    assert_eq!(
        node.docs.fetch(&node.alice.account_id_bytes()).unwrap(),
        Some(doc)
    );
}

#[test]
fn a_document_nobody_published_is_not_served() {
    let node = Directory::new();

    assert_eq!(node.docs.fetch(&node.bob.account_id_bytes()).unwrap(), None);
}

#[test]
fn a_higher_version_replaces_the_stored_document() {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &["public"])).unwrap();
    let second = node.alice.doc(2, &["public", "private"]);

    let outcome = node.docs.publish(&second).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Accepted { version: 2 });
    assert_eq!(
        node.docs.fetch(&node.alice.account_id_bytes()).unwrap(),
        Some(second)
    );
}

#[test]
fn a_byte_identical_retry_is_answered_as_applied_and_changes_nothing() {
    let node = Directory::new();
    let doc = node.alice.doc(3, &["public"]);
    let _ = node.docs.publish(&doc).unwrap();

    let outcome = node.docs.publish(&doc).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Identical { version: 3 });
    assert_eq!(
        node.docs.fetch(&node.alice.account_id_bytes()).unwrap(),
        Some(doc)
    );
}

#[test]
fn a_lower_version_is_stale_with_the_floor_and_the_stored_document_stays() {
    let node = Directory::new();
    let current = node.alice.doc(5, &["public"]);
    let _ = node.docs.publish(&current).unwrap();

    let outcome = node.docs.publish(&node.alice.doc(4, &["public"])).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Stale { current: 5 });
    assert_eq!(
        node.docs.fetch(&node.alice.account_id_bytes()).unwrap(),
        Some(current)
    );
}

#[test]
fn an_equal_version_with_different_bytes_is_stale() {
    let node = Directory::new();
    let current = node.alice.doc(5, &["public"]);
    let _ = node.docs.publish(&current).unwrap();

    let outcome = node.docs.publish(&node.alice.doc(5, &["other"])).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Stale { current: 5 });
    assert_eq!(
        node.docs.fetch(&node.alice.account_id_bytes()).unwrap(),
        Some(current)
    );
}

#[test]
fn a_stale_document_with_a_corrupted_signature_is_stale_not_invalid() {
    // The floor is checked before any signature (section 2.5 step 4), so a
    // replay of an old document costs a decode and nothing else.
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(5, &[])).unwrap();
    let old = node.alice.doc(4, &[]);

    for which in [Signature::Classical, Signature::PostQuantum] {
        let outcome = node
            .docs
            .publish(&doc_with_bad_signature(&old, which))
            .unwrap();
        assert_eq!(outcome, RecordPublishOutcome::Stale { current: 5 });
    }
}

#[test]
fn the_highest_possible_version_is_taken_once_and_nothing_follows_it() {
    let node = Directory::new();
    let last = node.alice.doc(u64::MAX, &["public"]);

    assert_eq!(
        node.docs.publish(&last).unwrap(),
        RecordPublishOutcome::Accepted { version: u64::MAX }
    );
    assert_eq!(
        node.docs.publish(&last).unwrap(),
        RecordPublishOutcome::Identical { version: u64::MAX }
    );
    assert_eq!(
        node.docs.publish(&node.alice.doc(u64::MAX, &[])).unwrap(),
        RecordPublishOutcome::Stale { current: u64::MAX }
    );
}

#[test]
fn a_bad_classical_signature_is_invalid_and_nothing_is_stored() {
    let node = Directory::new();
    let doc = doc_with_bad_signature(&node.alice.doc(1, &[]), Signature::Classical);

    let outcome = node.docs.publish(&doc).unwrap();

    assert_eq!(
        outcome,
        RecordPublishOutcome::Invalid(RecordError::InvalidSignature)
    );
    assert_eq!(
        node.docs.fetch(&node.alice.account_id_bytes()).unwrap(),
        None
    );
}

#[test]
fn a_bad_post_quantum_signature_is_invalid_and_nothing_is_stored() {
    let node = Directory::new();
    let doc = doc_with_bad_signature(&node.alice.doc(1, &[]), Signature::PostQuantum);

    let outcome = node.docs.publish(&doc).unwrap();

    assert_eq!(
        outcome,
        RecordPublishOutcome::Invalid(RecordError::InvalidSignature)
    );
    assert_eq!(
        node.docs.fetch(&node.alice.account_id_bytes()).unwrap(),
        None
    );
}

#[test]
fn a_bad_signature_does_not_move_the_floor_of_a_stored_document() {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &[])).unwrap();
    let forged = doc_with_bad_signature(&node.alice.doc(9, &[]), Signature::PostQuantum);

    let outcome = node.docs.publish(&forged).unwrap();

    assert_eq!(
        outcome,
        RecordPublishOutcome::Invalid(RecordError::InvalidSignature)
    );
    assert_eq!(
        node.docs.publish(&node.alice.doc(2, &[])).unwrap(),
        RecordPublishOutcome::Accepted { version: 2 }
    );
}

#[test]
fn a_record_one_byte_over_the_cap_is_refused_as_too_large_before_decoding() {
    let node = Directory::new();

    let outcome = node
        .docs
        .publish(&vec![0_u8; MAX_RECORD_BYTES + 1])
        .unwrap();

    assert!(matches!(
        outcome,
        RecordPublishOutcome::Invalid(RecordError::Encoding(RecordEncodingError::TooLarge { .. }))
    ));
}

#[test]
fn a_record_at_the_cap_is_decoded_and_refused_for_what_it_is() {
    let node = Directory::new();

    let outcome = node.docs.publish(&vec![0_u8; MAX_RECORD_BYTES]).unwrap();

    assert!(matches!(
        outcome,
        RecordPublishOutcome::Invalid(RecordError::Encoding(error))
            if !matches!(error, RecordEncodingError::TooLarge { .. })
    ));
}

#[test]
fn malformed_bytes_are_invalid_and_nothing_is_stored() {
    let node = Directory::new();
    let doc = node.alice.doc(1, &["public"]);
    let mut trailing = doc.clone();
    trailing.push(0);

    for bytes in [
        Vec::new(),
        vec![0xff; 40],
        trailing,
        doc[..doc.len() - 1].to_vec(),
    ] {
        assert!(matches!(
            node.docs.publish(&bytes).unwrap(),
            RecordPublishOutcome::Invalid(RecordError::Encoding(_))
        ));
    }
    assert_eq!(
        node.docs.fetch(&node.alice.account_id_bytes()).unwrap(),
        None
    );
}

#[test]
fn a_document_below_the_ratchet_of_its_row_is_format_refused() {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &[])).unwrap();
    node.raw()
        .execute("UPDATE identity_docs SET format = 3", [])
        .unwrap();

    let outcome = node.docs.publish(&node.alice.doc(2, &[])).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::FormatRefused);
}

#[test]
fn the_floor_is_the_one_of_the_file_not_of_the_handle() {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(7, &[])).unwrap();
    let restarted = node.another_docs_handle();

    let outcome = restarted.publish(&node.alice.doc(6, &[])).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Stale { current: 7 });
}
