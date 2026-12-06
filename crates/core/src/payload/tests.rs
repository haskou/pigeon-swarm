// SPDX-License-Identifier: AGPL-3.0-only
//! The reader of a device-bound payload on hand-built envelopes, and the plan
//! of the writer. The writer's bytes leave only through a session, so the round
//! trip through a real session is in `tests/it/grant_payload.rs`.

use pigeon_crypto::{
    mailbox_write_key::MailboxWriteKey,
    write_grant::{MAX_WRITE_GRANT_LEN, WriteGrant, WriteGrantError},
};
use pigeon_proto::{
    identity_records::NetworkId,
    mailbox_id::MailboxId,
    payload_envelope::{MAX_TEXT_BYTES, MAX_WRITE_GRANT_BODY_BYTES, PayloadEnvelopeError},
};

use super::{OpenedPayload, OutgoingPayload, PayloadOrigin, SizeClass};
use crate::{error::CoreError, padding};

/// A grant record as `pigeon_crypto::write_grant` lays it out, for the network
/// `public`, mailbox `mailbox` and registration version 3.
fn grant_record(mailbox: u8) -> Vec<u8> {
    let mut record = vec![1, 6];
    record.extend_from_slice(b"public");
    record.extend_from_slice(&[mailbox; 32]);
    record.extend_from_slice(&[0x5a; 32]);
    record.extend_from_slice(&3_u64.to_be_bytes());
    record
}

/// An envelope of version 1 with these entries, kind and body.
fn envelope(entries: &[(u8, &[u8])]) -> Vec<u8> {
    let mut bytes = vec![1];
    for (kind, body) in entries {
        bytes.push(*kind);
        bytes.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(body);
    }
    bytes
}

/// The text body of `hello`: the text version byte, then the text.
const TEXT_HELLO: &[u8] = b"\x01hello";

/// Reads `bytes` as a payload from another account, the origin of every
/// payload below that has text or a write grant.
fn read(bytes: &[u8]) -> Result<OpenedPayload, CoreError> {
    OpenedPayload::read(bytes, PayloadOrigin::OtherAccount)
}

fn own_grant(network: &[u8]) -> WriteGrant {
    let key = MailboxWriteKey::generate_for_tests().unwrap();
    WriteGrant::new(
        NetworkId::new(network.to_vec()).unwrap(),
        MailboxId::new([7; 32]),
        &key,
        1,
    )
}

#[test]
fn a_text_and_grant_payload_has_text_then_grant_entries() {
    let record = grant_record(9);
    let bytes = envelope(&[(0x01, TEXT_HELLO), (0x0C, &record)]);

    let opened = read(&bytes).unwrap();

    assert_eq!(opened.text(), Some(&b"hello"[..]));
    let grant = opened.into_parts().grant.unwrap();
    assert_eq!(grant.mailbox_id().as_bytes(), &[9; 32]);
    assert_eq!(grant.registration_version(), 3);
    assert_eq!(grant.network_id().as_bytes(), b"public");
}

#[test]
fn a_grant_only_payload_has_no_text() {
    let record = grant_record(9);

    let opened = read(&envelope(&[(0x0C, &record)])).unwrap();

    assert_eq!(opened.text(), None);
    assert!(opened.carries_grant());
}

#[test]
fn a_text_only_payload_carries_no_grant() {
    let opened = read(&envelope(&[(0x01, TEXT_HELLO)])).unwrap();

    assert_eq!(opened.text(), Some(&b"hello"[..]));
    assert!(!opened.carries_grant());
}

#[test]
fn a_grant_body_with_a_trailing_byte_refuses_the_payload() {
    let mut record = grant_record(9);
    record.push(0);
    let bytes = envelope(&[(0x01, TEXT_HELLO), (0x0C, &record)]);

    let refused = read(&bytes);

    assert!(matches!(
        refused,
        Err(CoreError::WriteGrant(WriteGrantError::TrailingBytes))
    ));
}

#[test]
fn a_grant_body_that_is_cut_short_refuses_the_payload() {
    let record = grant_record(9);
    let bytes = envelope(&[(0x0C, &record[..record.len() - 1])]);

    assert!(matches!(
        read(&bytes),
        Err(CoreError::WriteGrant(WriteGrantError::Truncated))
    ));
}

#[test]
fn a_raw_payload_without_an_envelope_is_refused() {
    assert!(matches!(
        read(b"hello"),
        Err(CoreError::PayloadEnvelope(
            PayloadEnvelopeError::UnknownVersion
        ))
    ));
    assert!(matches!(
        read(&[]),
        Err(CoreError::PayloadEnvelope(PayloadEnvelopeError::Truncated))
    ));
}

#[test]
fn a_grant_entry_before_the_text_entry_is_refused() {
    let record = grant_record(9);
    let bytes = envelope(&[(0x0C, &record), (0x01, TEXT_HELLO)]);

    assert!(matches!(
        read(&bytes),
        Err(CoreError::PayloadEnvelope(
            PayloadEnvelopeError::KindOutOfOrder
        ))
    ));
}

#[test]
fn the_write_grant_body_cap_equals_the_crypto_grant_maximum() {
    assert_eq!(MAX_WRITE_GRANT_BODY_BYTES, MAX_WRITE_GRANT_LEN);
    assert_eq!(MAX_WRITE_GRANT_BODY_BYTES, 329);
}

#[test]
fn the_plan_counts_the_version_and_one_header_per_entry() {
    let grant = own_grant(b"public");

    assert_eq!(
        OutgoingPayload::text(b"hello").envelope_length().unwrap(),
        1 + 5 + 1 + 5
    );
    assert_eq!(
        OutgoingPayload::grant_only(&grant)
            .envelope_length()
            .unwrap(),
        1 + 5 + grant.encoded_len()
    );
    assert_eq!(
        OutgoingPayload::text(b"hello")
            .with_grant(&grant)
            .envelope_length()
            .unwrap(),
        1 + 5 + 1 + 5 + 5 + grant.encoded_len()
    );
}

#[test]
fn an_empty_text_is_refused_before_anything_is_written() {
    assert!(matches!(
        OutgoingPayload::text(b"").envelope_length(),
        Err(CoreError::PayloadEnvelope(PayloadEnvelopeError::EmptyText))
    ));
    assert!(matches!(
        OutgoingPayload::text(b"").ratchet_plaintext(SizeClass::MailboxPut),
        Err(CoreError::PayloadEnvelope(PayloadEnvelopeError::EmptyText))
    ));
}

#[test]
fn a_text_that_is_not_utf8_is_refused_before_anything_is_written() {
    let bad = [0xE2, 0x82];

    assert!(matches!(
        OutgoingPayload::text(&bad).envelope_length(),
        Err(CoreError::PayloadEnvelope(PayloadEnvelopeError::NotUtf8))
    ));
    assert!(matches!(
        OutgoingPayload::text(&bad).ratchet_plaintext(SizeClass::MailboxPut),
        Err(CoreError::PayloadEnvelope(PayloadEnvelopeError::NotUtf8))
    ));
}

#[test]
fn a_text_over_the_text_room_is_refused_before_anything_is_written() {
    let largest = vec![b'x'; MAX_TEXT_BYTES];
    let one_more = vec![b'x'; MAX_TEXT_BYTES + 1];

    assert_eq!(
        OutgoingPayload::text(&largest).envelope_length().unwrap(),
        pigeon_proto::payload_envelope::MAX_ENVELOPE_BYTES
    );
    assert!(matches!(
        OutgoingPayload::text(&one_more).envelope_length(),
        Err(CoreError::PayloadEnvelope(
            PayloadEnvelopeError::TextTooLarge
        ))
    ));
    assert!(matches!(
        OutgoingPayload::text(&one_more).ratchet_plaintext(SizeClass::MailboxPut),
        Err(CoreError::PayloadEnvelope(
            PayloadEnvelopeError::TextTooLarge
        ))
    ));
}

#[test]
fn a_text_body_that_is_not_utf8_refuses_the_whole_payload_with_its_grant() {
    let record = grant_record(9);
    let mut text_body = vec![0x01];
    text_body.extend_from_slice(&[0xC0, 0xAF]);

    let refused = read(&envelope(&[(0x01, &text_body), (0x0C, &record)]));

    assert!(matches!(
        refused,
        Err(CoreError::PayloadEnvelope(PayloadEnvelopeError::NotUtf8))
    ));
}

#[test]
fn a_text_the_writer_plans_is_one_the_reader_takes_back_byte_exact() {
    let text = "a\u{FEFF}b\0\u{202E}";
    let length = OutgoingPayload::text(text.as_bytes())
        .envelope_length()
        .unwrap();
    let mut wire = vec![1, 0x01];
    wire.extend_from_slice(&u32::try_from(1 + text.len()).unwrap().to_be_bytes());
    wire.push(0x01);
    wire.extend_from_slice(text.as_bytes());

    assert_eq!(length, wire.len());
    assert_eq!(read(&wire).unwrap().text(), Some(text.as_bytes()));
}

#[test]
fn a_grant_only_payload_of_the_longest_network_id_fits_the_1024_byte_size() {
    let grant = own_grant(&[b'n'; 255]);
    assert_eq!(grant.encoded_len(), MAX_WRITE_GRANT_LEN);

    let length = OutgoingPayload::grant_only(&grant)
        .envelope_length()
        .unwrap();

    assert_eq!(length, 335);
    assert_eq!(padding::ratchet_padded_size(length).unwrap(), 1024);
}
