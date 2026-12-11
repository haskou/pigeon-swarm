// SPDX-License-Identifier: AGPL-3.0-only
//! The sender time entry (kind `0x10`) in the envelope rule: which kinds may
//! share an envelope with it, the one reason each refusal has, and the same
//! rule on the planned envelope of a sender (ADR 0021 section 2.6.2).

use pigeon_proto::payload_envelope::PayloadEnvelopeError;

use super::{ID, ID_BODY, TEXT_HELLO, TIME_BODY, envelope, grant_record, own_grant, read};
use crate::{
    error::CoreError,
    payload::{OpenedPayload, OutgoingPayload, PayloadOrigin, SizeClass},
};

const TEXT: u8 = 0x01;
const GRANT: u8 = 0x0C;
const BATCH: u8 = 0x0D;
const ID_KIND: u8 = 0x0E;
const ACK: u8 = 0x0F;
const TIME: u8 = 0x10;

/// The reason `bytes` are refused as a payload from another account.
fn reason(bytes: &[u8]) -> PayloadEnvelopeError {
    match read(bytes) {
        Err(CoreError::PayloadEnvelope(reason)) => reason,
        Err(other) => panic!("not an envelope refusal: {other}"),
        Ok(_) => panic!("the payload was accepted"),
    }
}

#[test]
fn a_text_needs_its_id_and_its_time_and_each_needs_the_text() {
    let record = grant_record(9);
    let cases: [(&str, Vec<u8>, PayloadEnvelopeError); 6] = [
        (
            "text and id, no time",
            envelope(&[(TEXT, TEXT_HELLO), (ID_KIND, ID_BODY)]),
            PayloadEnvelopeError::TextWithoutSenderTime,
        ),
        (
            "text, grant and id, no time",
            envelope(&[(TEXT, TEXT_HELLO), (GRANT, &record), (ID_KIND, ID_BODY)]),
            PayloadEnvelopeError::TextWithoutSenderTime,
        ),
        (
            "text and time, no id: the id rule is first",
            envelope(&[(TEXT, TEXT_HELLO), (TIME, TIME_BODY)]),
            PayloadEnvelopeError::TextWithoutMessageId,
        ),
        (
            "time alone",
            envelope(&[(TIME, TIME_BODY)]),
            PayloadEnvelopeError::SenderTimeWithoutText,
        ),
        (
            "id and time, no text: the id rule is first",
            envelope(&[(ID_KIND, ID_BODY), (TIME, TIME_BODY)]),
            PayloadEnvelopeError::MessageIdWithoutText,
        ),
        (
            "grant and time, no text",
            envelope(&[(GRANT, &record), (TIME, TIME_BODY)]),
            PayloadEnvelopeError::SenderTimeWithoutText,
        ),
    ];
    for (name, bytes, expected) in cases {
        assert_eq!(reason(&bytes), expected, "{name}");
    }
}

#[test]
fn a_time_beside_only_an_acknowledgement_is_refused() {
    assert_eq!(
        reason(&envelope(&[(ACK, ID_BODY), (TIME, TIME_BODY)])),
        PayloadEnvelopeError::SenderTimeWithoutText
    );
}

#[test]
fn a_time_beside_an_own_device_batch_is_refused_with_the_reason_of_its_origin() {
    let bytes = envelope(&[(BATCH, &[0x01; 144]), (TIME, TIME_BODY)]);

    assert!(matches!(
        OpenedPayload::read(&bytes, PayloadOrigin::OwnAccount),
        Err(CoreError::PayloadEnvelope(
            PayloadEnvelopeError::OwnPayloadNotGrantBatch
        ))
    ));
    assert_eq!(
        reason(&bytes),
        PayloadEnvelopeError::GrantBatchFromAnotherAccount
    );
}

#[test]
fn every_8_byte_time_is_read_as_its_big_endian_value() {
    for time in [0_u64, 1, 0x0102_0304_0506_0708, u64::MAX] {
        let body = time.to_be_bytes();
        let opened = read(&envelope(&[
            (TEXT, TEXT_HELLO),
            (ID_KIND, ID_BODY),
            (TIME, &body),
        ]))
        .unwrap();
        assert_eq!(opened.sender_time_ms(), Some(time), "{time}");
    }
}

#[test]
fn a_sender_time_that_is_not_8_bytes_refuses_the_payload() {
    for length in [1_usize, 7, 9, 16] {
        let body = vec![0x07; length];
        assert_eq!(
            reason(&envelope(&[
                (TEXT, TEXT_HELLO),
                (ID_KIND, ID_BODY),
                (TIME, &body)
            ])),
            PayloadEnvelopeError::BodyLengthNotFixed,
            "{length}"
        );
    }
}

#[test]
fn a_planned_grant_with_an_ack_is_refused_with_the_readers_reason() {
    let record = grant_record(9);
    let read_reason = reason(&envelope(&[(GRANT, &record), (ACK, ID_BODY)]));
    let grant = own_grant(b"public");
    let planned = OutgoingPayload::delivery_ack(&ID).with_grant(&grant);

    assert_eq!(read_reason, PayloadEnvelopeError::AckBesideControl);
    assert!(matches!(
        planned.envelope_length(),
        Err(CoreError::PayloadEnvelope(reason)) if reason == read_reason
    ));
    assert!(matches!(
        planned.ratchet_plaintext(SizeClass::MailboxPut),
        Err(CoreError::PayloadEnvelope(reason)) if reason == read_reason
    ));
}
