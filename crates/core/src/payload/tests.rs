// SPDX-License-Identifier: AGPL-3.0-only
//! The reader of a device-bound payload on hand-built envelopes, and the plan
//! of the writer. The writer's bytes leave only through a session, so the round
//! trip through a real session is in `tests/it/grant_payload.rs`.

use pigeon_crypto::{
    mailbox_write_key::MailboxWriteKey,
    session::binding::SessionBinding,
    write_grant::{GrantNode, MAX_WRITE_GRANT_LEN, WriteGrant, WriteGrantError},
};
use pigeon_proto::{
    identity_records::{MAX_RECORD_BYTES, NetworkId},
    mailbox_id::MailboxId,
    payload_envelope::{
        ENTRY_HEADER_BYTES, MAX_TEXT_BYTES, MAX_TEXT_ENVELOPE_BYTES, MAX_WRITE_GRANT_BODY_BYTES,
        PayloadEnvelopeError,
    },
};

use super::{OpenedPayload, OutgoingPayload, PayloadOrigin, SizeClass};
use crate::{
    error::CoreError,
    frame::{self, FrameLayout},
    outbox::MessageId,
    padding,
};

/// A grant record as `pigeon_crypto::write_grant` lays it out, for the network
/// `public`, mailbox `mailbox` and registration version 3.
fn grant_record(mailbox: u8) -> Vec<u8> {
    let mut record = vec![1, 6];
    record.extend_from_slice(b"public");
    record.extend_from_slice(&[mailbox; 32]);
    record.extend_from_slice(&[0x5a; 32]);
    record.extend_from_slice(&3_u64.to_be_bytes());
    record.push(6);
    record.extend_from_slice(b"node-a");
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

/// A message id body: 16 bytes.
const ID_BODY: &[u8] = &[0x6D; 16];

/// A sender time body: 8 bytes, big-endian [`SENT_MS`].
const TIME_BODY: &[u8] = &SENT_MS.to_be_bytes();

/// The sender time of every text below, in milliseconds.
const SENT_MS: u64 = 1_700_000_123_456;

/// The message id of [`ID_BODY`].
const ID: MessageId = MessageId::from_bytes([0x6D; 16]);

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
        GrantNode::new(b"node-a").unwrap(),
    )
}

#[test]
fn a_text_and_grant_payload_has_text_then_grant_entries() {
    let record = grant_record(9);
    let bytes = envelope(&[
        (0x01, TEXT_HELLO),
        (0x0C, &record),
        (0x0E, ID_BODY),
        (0x10, TIME_BODY),
    ]);

    let opened = read(&bytes).unwrap();

    assert_eq!(opened.text(), Some(&b"hello"[..]));
    assert_eq!(opened.message_id(), Some(&ID));
    assert_eq!(opened.sender_time_ms(), Some(SENT_MS));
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
    assert_eq!(opened.message_id(), None);
    assert_eq!(opened.sender_time_ms(), None);
    assert!(opened.carries_grant());
}

#[test]
fn a_text_only_payload_carries_no_grant() {
    let opened = read(&envelope(&[
        (0x01, TEXT_HELLO),
        (0x0E, ID_BODY),
        (0x10, TIME_BODY),
    ]))
    .unwrap();

    assert_eq!(opened.text(), Some(&b"hello"[..]));
    assert_eq!(opened.message_id(), Some(&ID));
    assert_eq!(opened.sender_time_ms(), Some(SENT_MS));
    assert!(!opened.carries_grant());
}

#[test]
fn a_grant_body_with_a_trailing_byte_refuses_the_payload() {
    let mut record = grant_record(9);
    record.push(0);
    let bytes = envelope(&[
        (0x01, TEXT_HELLO),
        (0x0C, &record),
        (0x0E, ID_BODY),
        (0x10, TIME_BODY),
    ]);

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
    let bytes = envelope(&[(0x0C, &record), (0x01, TEXT_HELLO), (0x0E, ID_BODY)]);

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
    assert_eq!(MAX_WRITE_GRANT_BODY_BYTES, 585);
}

#[test]
fn the_plan_counts_the_version_and_one_header_per_entry() {
    let grant = own_grant(b"public");

    assert_eq!(
        OutgoingPayload::text(b"hello", &ID, SENT_MS)
            .envelope_length()
            .unwrap(),
        1 + 5 + 1 + 5 + 5 + 16 + 5 + 8
    );
    assert_eq!(
        OutgoingPayload::grant_only(&grant)
            .envelope_length()
            .unwrap(),
        1 + 5 + grant.encoded_len()
    );
    assert_eq!(
        OutgoingPayload::text(b"hello", &ID, SENT_MS)
            .with_grant(&grant)
            .envelope_length()
            .unwrap(),
        1 + 5 + 1 + 5 + 5 + grant.encoded_len() + 5 + 16 + 5 + 8
    );
    assert_eq!(
        OutgoingPayload::delivery_ack(&ID)
            .envelope_length()
            .unwrap(),
        1 + 5 + 16
    );
}

#[test]
fn an_empty_text_is_refused_before_anything_is_written() {
    assert!(matches!(
        OutgoingPayload::text(b"", &ID, SENT_MS).envelope_length(),
        Err(CoreError::PayloadEnvelope(PayloadEnvelopeError::EmptyText))
    ));
    assert!(matches!(
        OutgoingPayload::text(b"", &ID, SENT_MS).ratchet_plaintext(SizeClass::MailboxPut),
        Err(CoreError::PayloadEnvelope(PayloadEnvelopeError::EmptyText))
    ));
}

#[test]
fn a_text_that_is_not_utf8_is_refused_before_anything_is_written() {
    let bad = [0xE2, 0x82];

    assert!(matches!(
        OutgoingPayload::text(&bad, &ID, SENT_MS).envelope_length(),
        Err(CoreError::PayloadEnvelope(PayloadEnvelopeError::NotUtf8))
    ));
    assert!(matches!(
        OutgoingPayload::text(&bad, &ID, SENT_MS).ratchet_plaintext(SizeClass::MailboxPut),
        Err(CoreError::PayloadEnvelope(PayloadEnvelopeError::NotUtf8))
    ));
}

#[test]
fn a_text_over_the_text_room_is_refused_before_anything_is_written() {
    let largest = vec![b'x'; MAX_TEXT_BYTES];
    let one_more = vec![b'x'; MAX_TEXT_BYTES + 1];

    assert_eq!(
        OutgoingPayload::text(&largest, &ID, SENT_MS)
            .envelope_length()
            .unwrap(),
        MAX_TEXT_ENVELOPE_BYTES - ENTRY_HEADER_BYTES - MAX_WRITE_GRANT_BODY_BYTES
    );
    assert!(matches!(
        OutgoingPayload::text(&one_more, &ID, SENT_MS).envelope_length(),
        Err(CoreError::PayloadEnvelope(
            PayloadEnvelopeError::TextTooLarge
        ))
    ));
    assert!(matches!(
        OutgoingPayload::text(&one_more, &ID, SENT_MS).ratchet_plaintext(SizeClass::MailboxPut),
        Err(CoreError::PayloadEnvelope(
            PayloadEnvelopeError::TextTooLarge
        ))
    ));
}

/// The largest first message a sender may have to write: both records at their cap, which no real
/// record reaches, so they are filler here.
#[test]
fn a_first_message_frame_with_both_records_at_their_cap_carries_the_longest_text_and_grant() {
    let (doc, list) = (vec![1; MAX_RECORD_BYTES], vec![2; MAX_RECORD_BYTES]);
    let binding = SessionBinding::from_bytes(&[0x42; 64]).unwrap();
    let text = vec![b'x'; MAX_TEXT_BYTES];
    let grant = WriteGrant::new(
        NetworkId::new(vec![b'n'; 255]).unwrap(),
        MailboxId::new([7; 32]),
        &MailboxWriteKey::generate_for_tests().unwrap(),
        1,
        GrantNode::new(&[b'a'; 255]).unwrap(),
    );
    let outgoing = OutgoingPayload::text(&text, &ID, SENT_MS).with_grant(&grant);
    assert_eq!(outgoing.envelope_length().unwrap(), MAX_TEXT_ENVELOPE_BYTES);
    assert!(
        outgoing
            .session_start_plaintext(&binding, &doc, &list)
            .is_ok()
    );

    let mut text_body = vec![0x01];
    text_body.extend_from_slice(&text);
    let mut record = vec![1, 255];
    record.extend_from_slice(&[b'n'; 255]);
    record.extend_from_slice(&[7; 32]);
    record.extend_from_slice(&[0x5a; 32]);
    record.extend_from_slice(&1_u64.to_be_bytes());
    record.push(255);
    record.extend_from_slice(&[b'a'; 255]);
    let payload = envelope(&[
        (0x01, &text_body),
        (0x0C, &record),
        (0x0E, ID_BODY),
        (0x10, TIME_BODY),
    ]);
    assert_eq!(payload.len(), MAX_TEXT_ENVELOPE_BYTES);
    let frame = frame::encode(&binding, &doc, &list, &payload).unwrap();
    let padded = padding::pad_session_start(&frame).unwrap();

    let read_back = padding::unpad_session_start(&padded).unwrap();
    let layout = FrameLayout::locate(read_back).unwrap();
    assert_eq!(layout.identity_doc(read_back), doc.as_slice());
    assert_eq!(layout.device_list(read_back), list.as_slice());
    let opened = read(layout.payload(read_back)).unwrap();
    assert_eq!(opened.text(), Some(text.as_slice()));
    assert!(opened.carries_grant());
}

#[test]
fn a_text_body_that_is_not_utf8_refuses_the_whole_payload_with_its_grant() {
    let record = grant_record(9);
    let mut text_body = vec![0x01];
    text_body.extend_from_slice(&[0xC0, 0xAF]);

    let refused = read(&envelope(&[
        (0x01, &text_body),
        (0x0C, &record),
        (0x0E, ID_BODY),
        (0x10, TIME_BODY),
    ]));

    assert!(matches!(
        refused,
        Err(CoreError::PayloadEnvelope(PayloadEnvelopeError::NotUtf8))
    ));
}

#[test]
fn a_text_the_writer_plans_is_one_the_reader_takes_back_byte_exact() {
    let text = "a\u{FEFF}b\0\u{202E}";
    let length = OutgoingPayload::text(text.as_bytes(), &ID, SENT_MS)
        .envelope_length()
        .unwrap();
    let mut wire = vec![1, 0x01];
    wire.extend_from_slice(&u32::try_from(1 + text.len()).unwrap().to_be_bytes());
    wire.push(0x01);
    wire.extend_from_slice(text.as_bytes());
    wire.extend_from_slice(&[0x0E, 0, 0, 0, 16]);
    wire.extend_from_slice(ID.as_bytes());
    wire.extend_from_slice(&[0x10, 0, 0, 0, 8]);
    wire.extend_from_slice(&SENT_MS.to_be_bytes());

    assert_eq!(length, wire.len());
    let opened = read(&wire).unwrap();
    assert_eq!(opened.text(), Some(text.as_bytes()));
    assert_eq!(opened.sender_time_ms(), Some(SENT_MS));
}

#[test]
fn a_grant_only_payload_of_the_longest_network_id_fits_the_1024_byte_size() {
    let grant = WriteGrant::new(
        NetworkId::new(vec![b'n'; 255]).unwrap(),
        MailboxId::new([7; 32]),
        &MailboxWriteKey::generate_for_tests().unwrap(),
        1,
        GrantNode::new(&[b'a'; 255]).unwrap(),
    );
    assert_eq!(grant.encoded_len(), MAX_WRITE_GRANT_LEN);

    let length = OutgoingPayload::grant_only(&grant)
        .envelope_length()
        .unwrap();

    assert_eq!(length, 6 + MAX_WRITE_GRANT_LEN);
    assert_eq!(padding::ratchet_padded_size(length).unwrap(), 1024);
}

#[test]
fn a_text_without_a_message_id_is_refused() {
    assert!(matches!(
        read(&envelope(&[(0x01, TEXT_HELLO)])),
        Err(CoreError::PayloadEnvelope(
            PayloadEnvelopeError::TextWithoutMessageId
        ))
    ));
    let record = grant_record(9);
    assert!(matches!(
        read(&envelope(&[(0x01, TEXT_HELLO), (0x0C, &record)])),
        Err(CoreError::PayloadEnvelope(
            PayloadEnvelopeError::TextWithoutMessageId
        ))
    ));
}

#[test]
fn a_message_id_without_a_text_is_refused() {
    assert!(matches!(
        read(&envelope(&[(0x0E, ID_BODY)])),
        Err(CoreError::PayloadEnvelope(
            PayloadEnvelopeError::MessageIdWithoutText
        ))
    ));
    let record = grant_record(9);
    assert!(matches!(
        read(&envelope(&[(0x0C, &record), (0x0E, ID_BODY)])),
        Err(CoreError::PayloadEnvelope(
            PayloadEnvelopeError::MessageIdWithoutText
        ))
    ));
}

#[test]
fn a_message_id_that_is_not_16_bytes_refuses_the_payload() {
    for length in [15_usize, 17] {
        let body = vec![0x6D; length];
        assert!(matches!(
            read(&envelope(&[(0x01, TEXT_HELLO), (0x0E, &body)])),
            Err(CoreError::PayloadEnvelope(
                PayloadEnvelopeError::BodyLengthNotFixed
            ))
        ));
    }
}

#[test]
fn an_acknowledgement_alone_is_read_as_its_id() {
    let opened = read(&envelope(&[(0x0F, ID_BODY)])).unwrap();

    assert_eq!(opened.delivery_ack(), Some(&ID));
    assert_eq!(opened.text(), None);
    assert_eq!(opened.message_id(), None);
    assert!(!opened.carries_grant());
}

#[test]
fn an_acknowledgement_beside_a_text_and_its_id_is_read_with_both() {
    let acked = [0x41; 16];
    let opened = read(&envelope(&[
        (0x01, TEXT_HELLO),
        (0x0E, ID_BODY),
        (0x0F, &acked),
        (0x10, TIME_BODY),
    ]))
    .unwrap();

    assert_eq!(opened.text(), Some(&b"hello"[..]));
    assert_eq!(opened.message_id(), Some(&ID));
    assert_eq!(opened.sender_time_ms(), Some(SENT_MS));
    assert_eq!(opened.delivery_ack(), Some(&MessageId::from_bytes(acked)));
}

#[test]
fn an_acknowledgement_beside_a_grant_only_message_is_refused() {
    let record = grant_record(9);
    assert!(matches!(
        read(&envelope(&[(0x0C, &record), (0x0F, ID_BODY)])),
        Err(CoreError::PayloadEnvelope(
            PayloadEnvelopeError::AckBesideControl
        ))
    ));
}

#[test]
fn an_acknowledgement_beside_a_text_its_id_and_a_grant_is_refused() {
    let record = grant_record(9);
    let acked = [0x41; 16];
    assert!(matches!(
        read(&envelope(&[
            (0x01, TEXT_HELLO),
            (0x0C, &record),
            (0x0E, ID_BODY),
            (0x0F, &acked),
            (0x10, TIME_BODY),
        ])),
        Err(CoreError::PayloadEnvelope(
            PayloadEnvelopeError::AckBesideControl
        ))
    ));
}

#[test]
fn an_acknowledgement_that_is_not_16_bytes_refuses_the_payload() {
    for length in [1_usize, 15, 17, 32] {
        let body = vec![0x6D; length];
        assert!(matches!(
            read(&envelope(&[(0x0F, &body)])),
            Err(CoreError::PayloadEnvelope(
                PayloadEnvelopeError::BodyLengthNotFixed
            ))
        ));
    }
}

#[test]
fn an_acknowledgement_from_an_own_device_is_refused_by_the_kind_rule() {
    assert!(matches!(
        OpenedPayload::read(&envelope(&[(0x0F, ID_BODY)]), PayloadOrigin::OwnAccount),
        Err(CoreError::PayloadEnvelope(
            PayloadEnvelopeError::OwnPayloadNotGrantBatch
        ))
    ));
}

#[test]
fn the_written_acknowledgement_is_the_one_entry_the_reader_takes_back() {
    let plaintext = OutgoingPayload::delivery_ack(&ID)
        .ratchet_plaintext(SizeClass::MailboxPut)
        .unwrap();
    let length = OutgoingPayload::delivery_ack(&ID)
        .envelope_length()
        .unwrap();
    // The ack-only message has the ordinary padding: the smallest padded size.
    assert_eq!(
        plaintext.len(),
        padding::ratchet_padded_size(length).unwrap()
    );
    let mut wire = vec![1, 0x0F, 0, 0, 0, 16];
    wire.extend_from_slice(ID.as_bytes());
    assert_eq!(length, wire.len());
    assert_eq!(read(&wire).unwrap().delivery_ack(), Some(&ID));
}

mod sender_time;
