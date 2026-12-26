// SPDX-License-Identifier: AGPL-3.0-only
//! The registration record with real keys and real signatures (ADR 0021
//! section 2.3). The frozen vectors, with an independent oracle, are in
//! `tests/it/mailbox_vectors.rs`.

use super::*;
use crate::error::IdentityKeyError;
use crate::mailbox_write_key::MailboxWriteKey;
use crate::work_count::{self, NO_WORK, WorkCounts};
use pigeon_keys::test_support::{libsignal_accepts, with_group_order_added};

fn mailbox_key() -> MailboxKey {
    MailboxKey::generate_for_tests().expect("mailbox key")
}

fn write_public() -> MailboxWritePublicKey {
    MailboxWriteKey::generate_for_tests()
        .expect("write key")
        .public_key()
        .expect("public key")
}

fn record(mailbox_key: &MailboxKey, version: u64) -> MailboxRegistration {
    MailboxRegistration::sign(mailbox_key, version, &write_public()).expect("record")
}

/// The whole message that the signer of `record` puts together.
fn message(record: &MailboxRegistration) -> Vec<u8> {
    [MAILBOX_KEYS_DOMAIN.as_bytes(), &record.signed_fields()].concat()
}

#[test]
fn a_signed_record_verifies_when_nothing_is_held() {
    let record = record(&mailbox_key(), 1);
    assert_eq!(
        record.verify(&VersionFloor::Unset),
        Ok(RegistrationOutcome::Newer)
    );
}

#[test]
fn the_signed_bytes_are_the_domain_the_key_the_version_and_the_write_key() {
    let mailbox_key = mailbox_key();
    let record = record(&mailbox_key, 0x0102_0304_0506_0708);
    let signed = message(&record);
    assert_eq!(signed.len(), 96);
    assert_eq!(&signed[..22], b"pigeon.mailbox-keys.v1");
    assert_eq!(
        signed[22..55],
        mailbox_key.public_key().expect("key").serialize()
    );
    assert_eq!(signed[55..63], [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(signed[63..], record.write_public_key().serialize());
}

#[test]
fn the_content_bytes_are_the_keys_the_version_and_the_signature() {
    let record = record(&mailbox_key(), 7);
    let content = record.content_bytes();
    assert_eq!(content.len(), 138);
    assert_eq!(content[..33], record.mailbox_public_key().serialize());
    assert_eq!(content[33..41], 7_u64.to_be_bytes());
    assert_eq!(content[41..74], record.write_public_key().serialize());
    assert_eq!(content[74..], *record.signature().as_bytes());
}

#[test]
fn the_mailbox_id_is_derived_from_the_mailbox_key_of_the_record() {
    let mailbox_key = mailbox_key();
    let record = record(&mailbox_key, 1);
    assert_eq!(
        record.mailbox_id(),
        mailbox_key.public_key().expect("key").mailbox_id()
    );
}

#[test]
fn a_record_parsed_from_its_parts_equals_the_record_that_was_signed() {
    let record = record(&mailbox_key(), 3);
    let parsed = MailboxRegistration::from_parts(
        &record.mailbox_public_key().serialize(),
        record.version(),
        &record.write_public_key().serialize(),
        record.signature().as_bytes(),
    );
    assert_eq!(parsed, Ok(record));
}

#[test]
fn a_changed_field_breaks_the_signature() {
    let record = record(&mailbox_key(), 1);
    let other_write = write_public().serialize();
    let other_mailbox = mailbox_key().public_key().expect("key").serialize();
    for (name, version, mailbox, write) in [
        (
            "version",
            2,
            record.mailbox_public_key().serialize(),
            record.write_public_key().serialize(),
        ),
        (
            "write key",
            1,
            record.mailbox_public_key().serialize(),
            other_write,
        ),
        (
            "mailbox key",
            1,
            other_mailbox,
            record.write_public_key().serialize(),
        ),
    ] {
        let changed = MailboxRegistration::from_parts(
            &mailbox,
            version,
            &write,
            record.signature().as_bytes(),
        )
        .expect("well-formed");
        assert_eq!(
            changed.verify(&VersionFloor::Unset),
            Err(MailboxRegistrationError::InvalidSignature),
            "{name}"
        );
    }
}

#[test]
fn a_signature_by_another_mailbox_key_is_refused() {
    let record = record(&mailbox_key(), 1);
    let squatter = mailbox_key();
    let stolen_signature = squatter
        .sign(MAILBOX_KEYS_DOMAIN, &record.signed_fields())
        .expect("sign");
    let forged_record = MailboxRegistration::from_parts(
        &record.mailbox_public_key().serialize(),
        1,
        &record.write_public_key().serialize(),
        stolen_signature.as_bytes(),
    )
    .expect("well-formed");
    assert_eq!(
        forged_record.verify(&VersionFloor::Unset),
        Err(MailboxRegistrationError::InvalidSignature)
    );
}

/// The same fields under another domain are not a registration: each domain has
/// its own meaning (ADR 0021 section 2.10). The read domain of the mailbox key is
/// covered by the frozen vector `signed-under-the-read-domain`. Signed by the
/// scalar: the typed signer admits no unregistered domain.
#[test]
fn a_signature_over_another_domain_is_not_a_registration() {
    let mailbox_key = mailbox_key();
    let record = record(&mailbox_key, 1);
    let mut under_other_domain = message(&record);
    under_other_domain[..22].copy_from_slice(&[b'x'; 22]);
    let signature = mailbox_key
        .scalar()
        .sign_whole_message(&under_other_domain)
        .expect("sign");
    let swapped = MailboxRegistration::from_parts(
        &record.mailbox_public_key().serialize(),
        1,
        &record.write_public_key().serialize(),
        &signature,
    )
    .expect("well-formed");
    assert_eq!(
        swapped.verify(&VersionFloor::Unset),
        Err(MailboxRegistrationError::InvalidSignature)
    );
}

#[test]
fn a_signature_with_the_group_order_added_is_refused() {
    let record = record(&mailbox_key(), 1);
    let malleated = with_group_order_added(record.signature().as_bytes()).expect("s < L");
    assert!(libsignal_accepts(
        &record.mailbox_public_key().serialize(),
        &message(&record),
        &malleated
    ));
    let swapped = MailboxRegistration::from_parts(
        &record.mailbox_public_key().serialize(),
        1,
        &record.write_public_key().serialize(),
        &malleated,
    )
    .expect("well-formed");
    assert_eq!(
        swapped.verify(&VersionFloor::Unset),
        Err(MailboxRegistrationError::InvalidSignature)
    );
}

#[test]
fn parsing_refuses_keys_that_are_not_canonical_and_signatures_that_are_not_64_bytes() {
    let record = record(&mailbox_key(), 1);
    let mailbox = record.mailbox_public_key().serialize();
    let write = record.write_public_key().serialize();
    let signature = *record.signature().as_bytes();
    let mut mailbox_bit_255 = mailbox;
    mailbox_bit_255[32] |= 0x80;
    assert_eq!(
        MailboxRegistration::from_parts(&mailbox_bit_255, 1, &write, &signature),
        Err(MailboxRegistrationError::MailboxKey(
            IdentityKeyError::NotCanonical
        ))
    );
    assert_eq!(
        MailboxRegistration::from_parts(&mailbox, 1, &write[1..], &signature),
        Err(MailboxRegistrationError::WriteKey(
            IdentityKeyError::BadLength
        ))
    );
    assert_eq!(
        MailboxRegistration::from_parts(&mailbox, 1, &write, &signature[..63]),
        Err(MailboxRegistrationError::InvalidSignature)
    );
}

#[test]
fn a_higher_version_replaces_the_held_one() {
    let mailbox_key = mailbox_key();
    let held = record(&mailbox_key, 1);
    let newer = record(&mailbox_key, 2);
    assert_eq!(
        newer.verify(&VersionFloor::Held(&held)),
        Ok(RegistrationOutcome::Newer)
    );
}

#[test]
fn an_older_version_is_refused() {
    let mailbox_key = mailbox_key();
    let held = record(&mailbox_key, 2);
    let older = record(&mailbox_key, 1);
    assert_eq!(
        older.verify(&VersionFloor::Held(&held)),
        Err(MailboxRegistrationError::VersionNotAboveFloor)
    );
}

#[test]
fn the_same_bytes_are_idempotent() {
    let held = record(&mailbox_key(), 2);
    assert_eq!(
        held.verify(&VersionFloor::Held(&held)),
        Ok(RegistrationOutcome::Repeat)
    );
}

#[test]
fn the_same_version_with_other_bytes_is_a_distinct_error() {
    let mailbox_key = mailbox_key();
    let held = record(&mailbox_key, 2);
    // A different write key at the same version.
    let rival = record(&mailbox_key, 2);
    assert_eq!(
        rival.verify(&VersionFloor::Held(&held)),
        Err(MailboxRegistrationError::SameVersionOtherBytes)
    );
    // The same fields signed again: other bytes too, because the signature is part of them.
    let resigned =
        MailboxRegistration::sign(&mailbox_key, 2, held.write_public_key()).expect("record");
    assert_ne!(resigned.signature(), held.signature());
    assert_eq!(
        resigned.verify(&VersionFloor::Held(&held)),
        Err(MailboxRegistrationError::SameVersionOtherBytes)
    );
}

#[test]
fn a_held_record_of_another_mailbox_is_no_floor() {
    let held = record(&mailbox_key(), 1);
    let record = record(&mailbox_key(), 5);
    assert_eq!(
        record.verify(&VersionFloor::Held(&held)),
        Err(MailboxRegistrationError::FloorOfAnotherMailbox)
    );
}

#[test]
fn a_tombstone_keeps_the_floor_after_the_registration_is_removed() {
    let mailbox_key = mailbox_key();
    let tombstone = VersionFloor::Tombstone { highest_version: 2 };
    assert_eq!(
        record(&mailbox_key, 3).verify(&tombstone),
        Ok(RegistrationOutcome::Newer)
    );
    for version in [0, 1, 2] {
        assert_eq!(
            record(&mailbox_key, version).verify(&tombstone),
            Err(MailboxRegistrationError::VersionNotAboveFloor),
            "version {version}"
        );
    }
}

#[test]
fn nothing_is_above_the_highest_version() {
    let mailbox_key = mailbox_key();
    let highest = record(&mailbox_key, u64::MAX);
    assert_eq!(
        highest.verify(&VersionFloor::Unset),
        Ok(RegistrationOutcome::Newer)
    );
    assert_eq!(
        highest.verify(&VersionFloor::Tombstone {
            highest_version: u64::MAX
        }),
        Err(MailboxRegistrationError::VersionNotAboveFloor)
    );
}

/// The floor is checked before the signature (ADR 0021 section 2.3 order), so a
/// stale record with a bad signature reports the version, not the signature.
#[test]
fn the_floor_is_checked_before_the_signature() {
    let mailbox_key = mailbox_key();
    let held = record(&mailbox_key, 5);
    let stale = record(&mailbox_key, 1);
    let broken = MailboxRegistration::from_parts(
        &stale.mailbox_public_key().serialize(),
        1,
        &stale.write_public_key().serialize(),
        &[0; 64],
    )
    .expect("well-formed");
    assert_eq!(
        broken.verify(&VersionFloor::Held(&held)),
        Err(MailboxRegistrationError::VersionNotAboveFloor)
    );
}

#[test]
fn a_byte_identical_record_with_a_bad_signature_is_still_refused() {
    let mailbox_key = mailbox_key();
    let held = record(&mailbox_key, 1);
    // Same fields, same signature length, but a signature that is not valid:
    // not byte-identical, so it is refused as other bytes before the signature.
    let broken = MailboxRegistration::from_parts(
        &held.mailbox_public_key().serialize(),
        1,
        &held.write_public_key().serialize(),
        &[0; 64],
    )
    .expect("well-formed");
    assert_eq!(
        broken.verify(&VersionFloor::Held(&held)),
        Err(MailboxRegistrationError::SameVersionOtherBytes)
    );
    // A held record that itself carries a bad signature: identical bytes pass the
    // floor, and the signature check still refuses it.
    assert_eq!(
        broken.verify(&VersionFloor::Held(&broken)),
        Err(MailboxRegistrationError::InvalidSignature)
    );
}

/// The record of `record` with `signature` in place of its own.
fn with_signature(record: &MailboxRegistration, signature: &[u8]) -> MailboxRegistration {
    MailboxRegistration::from_parts(
        &record.mailbox_public_key().serialize(),
        record.version(),
        &record.write_public_key().serialize(),
        signature,
    )
    .expect("well-formed")
}

#[test]
fn a_valid_signature_gives_a_verified_record_equal_to_the_input() {
    let record = record(&mailbox_key(), 4);
    let verified = record.verify_signature().expect("valid signature");
    assert_eq!(verified.record(), &record);
}

#[test]
fn a_signature_by_another_mailbox_key_never_gives_a_verified_record() {
    let record = record(&mailbox_key(), 1);
    let stolen = mailbox_key()
        .sign(MAILBOX_KEYS_DOMAIN, &record.signed_fields())
        .expect("sign");
    assert_eq!(
        with_signature(&record, stolen.as_bytes()).verify_signature(),
        Err(MailboxRegistrationError::InvalidSignature)
    );
}

#[test]
fn a_signature_with_the_group_order_added_never_gives_a_verified_record() {
    let record = record(&mailbox_key(), 1);
    let malleated = with_group_order_added(record.signature().as_bytes()).expect("s < L");
    assert!(libsignal_accepts(
        &record.mailbox_public_key().serialize(),
        &message(&record),
        &malleated
    ));
    assert_eq!(
        with_signature(&record, &malleated).verify_signature(),
        Err(MailboxRegistrationError::InvalidSignature)
    );
}

#[test]
fn a_changed_field_never_gives_a_verified_record() {
    let record = record(&mailbox_key(), 1);
    let other_version = MailboxRegistration::from_parts(
        &record.mailbox_public_key().serialize(),
        2,
        &record.write_public_key().serialize(),
        record.signature().as_bytes(),
    )
    .expect("well-formed");
    assert_eq!(
        other_version.verify_signature(),
        Err(MailboxRegistrationError::InvalidSignature)
    );
}

/// Counts of one step, after the fixtures (which sign and verify too).
fn work_of(step: impl FnOnce()) -> WorkCounts {
    work_count::reset();
    step();
    work_count::take()
}

#[test]
fn verify_signature_is_one_classical_check_and_no_hash_and_no_key_check() {
    let record = record(&mailbox_key(), 1);
    let wrong_key = with_signature(
        &record,
        mailbox_key()
            .sign(MAILBOX_KEYS_DOMAIN, &record.signed_fields())
            .expect("sign")
            .as_bytes(),
    );
    let one_check = WorkCounts {
        classical_signature_checks: 1,
        ..NO_WORK
    };
    assert_eq!(
        work_of(|| assert!(record.verify_signature().is_ok())),
        one_check
    );
    assert_eq!(
        work_of(|| assert!(wrong_key.verify_signature().is_err())),
        one_check
    );
}

#[test]
fn verify_signature_costs_what_verify_costs_against_nothing() {
    let record = record(&mailbox_key(), 1);
    let two_step = work_of(|| assert!(record.verify_signature().is_ok()));
    let one_step = work_of(|| assert!(record.verify(&VersionFloor::Unset).is_ok()));
    assert_eq!(two_step, one_step);
}

#[test]
fn check_floor_does_no_work_for_any_kind_of_floor() {
    let mailbox_key = mailbox_key();
    let held = record(&mailbox_key, 1);
    let verified = record(&mailbox_key, 2).verify_signature().expect("valid");
    let floors = [
        VersionFloor::Unset,
        VersionFloor::Tombstone { highest_version: 1 },
        VersionFloor::Held(&held),
    ];
    for floor in &floors {
        assert_eq!(
            work_of(|| assert!(verified.check_floor(floor).is_ok())),
            NO_WORK
        );
    }
}

#[test]
fn check_floor_gives_the_answer_of_verify_for_each_kind_of_floor() {
    let mailbox_key = mailbox_key();
    let held = record(&mailbox_key, 2);
    let older = record(&mailbox_key, 1);
    let newer = record(&mailbox_key, 3);
    for (record, floor) in [
        (&newer, VersionFloor::Held(&held)),
        (&older, VersionFloor::Held(&held)),
        (&held, VersionFloor::Held(&held)),
        (&older, VersionFloor::Tombstone { highest_version: 1 }),
        (&newer, VersionFloor::Tombstone { highest_version: 1 }),
        (&older, VersionFloor::Unset),
    ] {
        let verified = record.verify_signature().expect("valid");
        assert_eq!(verified.check_floor(&floor), record.verify(&floor));
    }
}

/// The two-step path puts the signature first: a record that fails both reports
/// the signature (the documented difference from `verify`).
#[test]
fn the_two_step_path_reports_the_signature_when_both_checks_fail() {
    let held = record(&mailbox_key(), 5);
    let broken = with_signature(&held, &[0; 64]);
    assert_eq!(
        broken.verify(&VersionFloor::Held(&held)),
        Err(MailboxRegistrationError::SameVersionOtherBytes)
    );
    assert_eq!(
        broken.verify_signature(),
        Err(MailboxRegistrationError::InvalidSignature)
    );
}
