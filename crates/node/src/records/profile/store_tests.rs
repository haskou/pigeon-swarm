// SPDX-License-Identifier: AGPL-3.0-only
//! ADR 0014 sections 2.4, 2.9 and 2.13 for the `Profile`: who may write it,
//! the floor, and the refusals that teach nothing.

use pigeon_crypto::error::RecordError;
use pigeon_proto::identity_records::{MAX_RECORD_BYTES, RecordEncodingError};

use super::ProfileStore as _;
use crate::records::fixtures::{
    Directory, Signature, account_id_of, profile_claiming, profile_with_bad_signature,
};
use crate::records::identity_doc::IdentityDocStore as _;
use crate::records::{RecordPublishOutcome, RecordStoreError};

/// A node that knows Alice's `IdentityDoc`.
fn node_with_alice() -> Directory {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &["public"])).unwrap();
    node
}

#[test]
fn a_profile_for_an_account_without_an_identity_doc_is_unknown_account() {
    let node = Directory::new();

    let outcome = node.profiles.publish(&node.bob.profile(1, "Bob")).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::UnknownAccount);
    assert_eq!(
        node.profiles.fetch(&node.bob.account_id_bytes()).unwrap(),
        None
    );
}

#[test]
fn the_first_profile_is_stored_and_served_unchanged() {
    let node = node_with_alice();
    let profile = node.alice.profile(1, "Alice");

    let outcome = node.profiles.publish(&profile).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Accepted { version: 1 });
    assert_eq!(
        node.profiles.fetch(&node.alice.account_id_bytes()).unwrap(),
        Some(profile)
    );
}

#[test]
fn a_higher_version_replaces_the_stored_profile() {
    let node = node_with_alice();
    let _ = node
        .profiles
        .publish(&node.alice.profile(1, "Alice"))
        .unwrap();
    let renamed = node.alice.profile(2, "Alice B.");

    let outcome = node.profiles.publish(&renamed).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Accepted { version: 2 });
    assert_eq!(
        node.profiles.fetch(&node.alice.account_id_bytes()).unwrap(),
        Some(renamed)
    );
}

#[test]
fn a_byte_identical_retry_is_answered_as_applied() {
    let node = node_with_alice();
    let profile = node.alice.profile(4, "Alice");
    let _ = node.profiles.publish(&profile).unwrap();

    let outcome = node.profiles.publish(&profile).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Identical { version: 4 });
}

#[test]
fn a_lower_or_equal_version_with_other_bytes_is_stale_and_the_profile_stays() {
    let node = node_with_alice();
    let current = node.alice.profile(5, "Alice");
    let _ = node.profiles.publish(&current).unwrap();

    for older in [
        node.alice.profile(4, "Alice"),
        node.alice.profile(5, "Other"),
    ] {
        assert_eq!(
            node.profiles.publish(&older).unwrap(),
            RecordPublishOutcome::Stale { current: 5 }
        );
    }
    assert_eq!(
        node.profiles.fetch(&node.alice.account_id_bytes()).unwrap(),
        Some(current)
    );
}

#[test]
fn a_stale_profile_with_a_corrupted_signature_is_stale_not_invalid() {
    let node = node_with_alice();
    let _ = node
        .profiles
        .publish(&node.alice.profile(5, "Alice"))
        .unwrap();
    let old = node.alice.profile(4, "Alice");

    for which in [Signature::Classical, Signature::PostQuantum] {
        let outcome = node
            .profiles
            .publish(&profile_with_bad_signature(&old, which))
            .unwrap();
        assert_eq!(outcome, RecordPublishOutcome::Stale { current: 5 });
    }
}

#[test]
fn a_profile_with_a_bad_signature_is_invalid_and_nothing_is_stored() {
    let node = node_with_alice();

    for which in [Signature::Classical, Signature::PostQuantum] {
        let forged = profile_with_bad_signature(&node.alice.profile(1, "Alice"), which);
        assert_eq!(
            node.profiles.publish(&forged).unwrap(),
            RecordPublishOutcome::Invalid(RecordError::InvalidSignature)
        );
    }
    assert_eq!(
        node.profiles.fetch(&node.alice.account_id_bytes()).unwrap(),
        None
    );
}

#[test]
fn a_profile_signed_by_another_account_is_refused_as_not_the_writer() {
    let node = node_with_alice();
    let _ = node.docs.publish(&node.bob.doc(1, &[])).unwrap();
    // Bob signs a profile for Alice's account: the signatures are Bob's.
    let forged = profile_claiming(
        &node.bob.profile(1, "Not Alice"),
        &account_id_of(&node.alice),
    );

    let outcome = node.profiles.publish(&forged).unwrap();

    assert_eq!(
        outcome,
        RecordPublishOutcome::Invalid(RecordError::InvalidSignature)
    );
    assert_eq!(
        node.profiles.fetch(&node.alice.account_id_bytes()).unwrap(),
        None
    );
}

#[test]
fn a_record_one_byte_over_the_cap_is_refused_as_too_large() {
    let node = node_with_alice();

    let outcome = node
        .profiles
        .publish(&vec![0_u8; MAX_RECORD_BYTES + 1])
        .unwrap();

    assert!(matches!(
        outcome,
        RecordPublishOutcome::Invalid(RecordError::Encoding(RecordEncodingError::TooLarge { .. }))
    ));
}

#[test]
fn malformed_bytes_are_invalid_before_the_account_is_looked_up() {
    // No stored document for this account: a malformed record is `INVALID`,
    // not `UNKNOWN_ACCOUNT`, so the shape is checked first (section 2.5).
    let node = Directory::new();
    let profile = node.bob.profile(1, "Bob");
    let mut trailing = profile.clone();
    trailing.push(0);

    for bytes in [Vec::new(), vec![0xff; 40], trailing] {
        assert!(matches!(
            node.profiles.publish(&bytes).unwrap(),
            RecordPublishOutcome::Invalid(RecordError::Encoding(_))
        ));
    }
}

#[test]
fn the_floor_is_the_one_of_the_file_not_of_the_handle() {
    let node = node_with_alice();
    let _ = node
        .profiles
        .publish(&node.alice.profile(7, "Alice"))
        .unwrap();
    let restarted =
        super::SqliteProfileStore::open(&node.path, node.docs.clone(), node.gate.clone()).unwrap();

    let outcome = restarted.publish(&node.alice.profile(6, "Alice")).unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Stale { current: 7 });
}

#[test]
fn a_profile_under_a_ratchet_above_its_format_is_refused() {
    let node = node_with_alice();
    let _ = node
        .profiles
        .publish(&node.alice.profile(1, "Alice"))
        .unwrap();
    node.raw()
        .execute("UPDATE profiles SET format = 3", [])
        .unwrap();

    let outcome = node
        .profiles
        .publish(&node.alice.profile(2, "Alice"))
        .unwrap();

    assert_eq!(outcome, RecordPublishOutcome::FormatRefused);
}

#[test]
fn a_stored_profile_that_does_not_decode_refuses_the_writes_of_its_account() {
    let node = node_with_alice();
    let _ = node
        .profiles
        .publish(&node.alice.profile(1, "Alice"))
        .unwrap();
    node.raw()
        .execute("UPDATE profiles SET record = x'00'", [])
        .unwrap();

    assert!(matches!(
        node.profiles.publish(&node.alice.profile(2, "Alice")),
        Err(RecordStoreError::CorruptRecord)
    ));
}

#[test]
fn a_stored_profile_with_an_unknown_format_refuses_the_writes_of_its_account() {
    let node = node_with_alice();
    let _ = node
        .profiles
        .publish(&node.alice.profile(1, "Alice"))
        .unwrap();
    node.raw()
        .execute_batch("PRAGMA ignore_check_constraints = 1; UPDATE profiles SET format = 0;")
        .unwrap();

    assert!(matches!(
        node.profiles.publish(&node.alice.profile(2, "Alice")),
        Err(RecordStoreError::CorruptRecord)
    ));
}
