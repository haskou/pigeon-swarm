// SPDX-License-Identifier: AGPL-3.0-only
//! The grant record with real keys (ADR 0021 section 2.5). The end-to-end path
//! through real libsignal sessions is in `tests/write_grant.rs`.

use zeroize::ZeroizeOnDrop;

use super::*;
use crate::clock::tests::clock_at_millis;
use crate::mailbox_key::MailboxKey;
use crate::mailbox_write_proof::{BlobDigest, MailboxWriteProof};

fn write_key() -> MailboxWriteKey {
    MailboxWriteKey::generate(None, &clock_at_millis(1)).expect("write key")
}

fn network(bytes: &[u8]) -> NetworkId {
    NetworkId::new(bytes.to_vec()).expect("network id")
}

fn id(seed: u8) -> MailboxId {
    MailboxId::new([seed; 32])
}

fn written(grant: &WriteGrant) -> Vec<u8> {
    let mut payload = SecretPayload::with_capacity(MAX_WRITE_GRANT_LEN + 10).expect("payload");
    grant.append_to(&mut payload).expect("fits");
    payload.plaintext_for_tests().to_vec()
}

fn key_bytes(key: &MailboxWriteKey) -> Vec<u8> {
    key.scalar().expose().to_vec()
}

#[test]
fn the_record_is_version_network_mailbox_key_and_registration_version() {
    let key = write_key();
    let grant = WriteGrant::new(network(b"public"), id(7), &key, 0x0102_0304_0506_0708);
    let record = written(&grant);
    assert_eq!(record.len(), grant.encoded_len());
    assert_eq!(record.len(), 1 + 1 + 6 + 32 + 32 + 8);
    assert_eq!(record[0], 1);
    assert_eq!(record[1], 6);
    assert_eq!(&record[2..8], b"public");
    assert_eq!(record[8..40], [7; 32]);
    assert_eq!(record[40..72], *key_bytes(&key));
    assert_eq!(record[72..], [1, 2, 3, 4, 5, 6, 7, 8]);
}

#[test]
fn the_longest_record_is_329_bytes() {
    let grant = WriteGrant::new(network(&[b'n'; 255]), id(1), &write_key(), 1);
    assert_eq!(grant.encoded_len(), 329);
    assert_eq!(written(&grant).len(), 329);
    assert_eq!(MAX_WRITE_GRANT_LEN, 329);
}

#[test]
fn a_record_parses_back_to_the_same_grant() {
    let key = write_key();
    let grant = WriteGrant::new(network(b"family"), id(3), &key, 9);
    let parsed = WriteGrant::parse(&written(&grant)).expect("parses");
    assert_eq!(parsed.network_id(), &network(b"family"));
    assert_eq!(parsed.mailbox_id(), &id(3));
    assert_eq!(parsed.registration_version(), 9);
    assert_eq!(key_bytes(parsed.write_key()), key_bytes(&key));
    assert_eq!(
        parsed.write_key().public_key(),
        key.public_key(),
        "the same public half"
    );
}

#[test]
fn the_grant_holds_its_own_copy_of_the_key() {
    let key = write_key();
    let grant = WriteGrant::new(network(b"public"), id(3), &key, 1);
    assert_eq!(key_bytes(grant.write_key()), key_bytes(&key));
    let moved = grant.into_write_key();
    assert_eq!(moved.public_key(), key.public_key());
}

#[test]
fn a_prefix_parse_reports_how_many_bytes_the_record_took() {
    let grant = WriteGrant::new(network(b"public"), id(3), &write_key(), 1);
    let mut payload = written(&grant);
    let record_len = payload.len();
    payload.extend_from_slice(&[0xee; 20]);
    let (_, consumed) = WriteGrant::parse_prefix(&payload).expect("parses");
    assert_eq!(consumed, record_len);
}

#[test]
fn an_exact_parse_refuses_bytes_after_the_record() {
    let grant = WriteGrant::new(network(b"public"), id(3), &write_key(), 1);
    let mut record = written(&grant);
    record.push(0);
    assert_eq!(
        WriteGrant::parse(&record).err(),
        Some(WriteGrantError::TrailingBytes)
    );
}

#[test]
fn a_record_cut_at_any_length_is_truncated() {
    let grant = WriteGrant::new(network(b"public"), id(3), &write_key(), 1);
    let record = written(&grant);
    for length in 0..record.len() {
        assert_eq!(
            WriteGrant::parse_prefix(&record[..length]).err(),
            Some(WriteGrantError::Truncated),
            "{length} bytes"
        );
    }
}

#[test]
fn an_unknown_version_byte_is_refused() {
    let grant = WriteGrant::new(network(b"public"), id(3), &write_key(), 1);
    for version in [0_u8, 2, 255] {
        let mut record = written(&grant);
        record[0] = version;
        assert_eq!(
            WriteGrant::parse(&record).err(),
            Some(WriteGrantError::UnsupportedVersion),
            "version {version}"
        );
    }
}

#[test]
fn an_empty_network_id_is_refused() {
    let grant = WriteGrant::new(network(b"x"), id(3), &write_key(), 1);
    let record = written(&grant);
    // Version, length 0, then the rest of the fields.
    let mut empty = vec![1, 0];
    empty.extend_from_slice(&record[3..]);
    assert_eq!(
        WriteGrant::parse(&empty).err(),
        Some(WriteGrantError::EmptyNetworkId)
    );
}

#[test]
fn a_record_that_does_not_fit_the_payload_is_refused_and_writes_nothing() {
    let grant = WriteGrant::new(network(b"public"), id(3), &write_key(), 1);
    let mut payload = SecretPayload::with_capacity(grant.encoded_len() - 1).expect("payload");
    assert_eq!(grant.append_to(&mut payload), Err(SecretPayloadError::Full));
    assert!(payload.is_empty());
}

#[test]
fn a_grant_is_zeroize_on_drop_through_its_key() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    const _: fn(WriteGrant) -> MailboxWriteKey = |grant| grant.write_key;
    assert_zeroize_on_drop::<MailboxWriteKey>();
    assert_zeroize_on_drop::<WriteGrant>();
}

#[test]
fn a_record_that_fills_the_payload_to_the_byte_is_written() {
    let grant = WriteGrant::new(network(b"public"), id(3), &write_key(), 1);
    let mut payload = SecretPayload::with_capacity(grant.encoded_len()).expect("payload");
    assert_eq!(grant.append_to(&mut payload), Ok(()));
    assert_eq!(payload.remaining(), 0);
}

fn registration(
    mailbox_key: &MailboxKey,
    version: u64,
    write_key: &MailboxWriteKey,
) -> MailboxRegistration {
    MailboxRegistration::sign(
        mailbox_key,
        version,
        &write_key.public_key().expect("public key"),
    )
    .expect("record")
}

#[test]
fn a_grant_matches_the_registration_of_its_mailbox_version_and_key() {
    let mailbox_key = MailboxKey::generate(None, &clock_at_millis(1)).expect("mailbox key");
    let key = write_key();
    let record = registration(&mailbox_key, 4, &key);
    let grant = WriteGrant::new(network(b"public"), record.mailbox_id(), &key, 4);
    assert_eq!(grant.check_registration(&record), Ok(()));
}

#[test]
fn a_grant_for_another_mailbox_version_or_key_does_not_match() {
    let mailbox_key = MailboxKey::generate(None, &clock_at_millis(1)).expect("mailbox key");
    let key = write_key();
    let record = registration(&mailbox_key, 4, &key);
    let other_mailbox = WriteGrant::new(network(b"public"), id(9), &key, 4);
    assert_eq!(
        other_mailbox.check_registration(&record),
        Err(WriteGrantError::WrongMailbox)
    );
    let other_version = WriteGrant::new(network(b"public"), record.mailbox_id(), &key, 5);
    assert_eq!(
        other_version.check_registration(&record),
        Err(WriteGrantError::WrongVersion)
    );
    let other_key = WriteGrant::new(network(b"public"), record.mailbox_id(), &write_key(), 4);
    assert_eq!(
        other_key.check_registration(&record),
        Err(WriteGrantError::WrongWriteKey)
    );
}

#[test]
fn a_parsed_grant_signs_a_put_the_registered_key_accepts() {
    let mailbox_key = MailboxKey::generate(None, &clock_at_millis(1)).expect("mailbox key");
    let key = write_key();
    let record = registration(&mailbox_key, 1, &key);
    let grant = WriteGrant::new(network(b"public"), record.mailbox_id(), &key, 1);
    let parsed = WriteGrant::parse(&written(&grant)).expect("parses");
    let proof =
        MailboxWriteProof::sign(parsed.write_key(), parsed.mailbox_id(), 5, b"blob").expect("sign");
    assert_eq!(
        proof.verify(
            record.write_public_key(),
            &record.mailbox_id(),
            &BlobDigest::of(b"blob")
        ),
        Ok(())
    );
}

#[test]
fn every_error_has_a_message() {
    for error in [
        WriteGrantError::Truncated,
        WriteGrantError::TrailingBytes,
        WriteGrantError::UnsupportedVersion,
        WriteGrantError::EmptyNetworkId,
        WriteGrantError::WrongMailbox,
        WriteGrantError::WrongVersion,
        WriteGrantError::WrongWriteKey,
        WriteGrantError::Internal,
    ] {
        assert_ne!(error.to_string(), "");
    }
}
