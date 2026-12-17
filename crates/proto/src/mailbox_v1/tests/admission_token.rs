// SPDX-License-Identifier: AGPL-3.0-only
//! The admission token of a `Register` (ADR 0021 section 2.3.1): absent or
//! exactly 32 bytes, nothing of it in a `Debug`, a cap that counts it.

use super::*;
use crate::mailbox_v1::{
    MailboxField,
    limits::{MAX_REGISTER_REQUEST_BYTES, MAX_REGISTRATION_RECORD_BYTES},
};

/// The `Register` body of the envelope, with `token` as the wire field.
fn register_bytes(token: Vec<u8>) -> Vec<u8> {
    request_envelope(wire::mailbox_request::Body::Register(
        wire::RegisterRequest {
            record: Some(record().to_wire()),
            admission_token: token,
        },
    ))
}

#[test]
fn a_register_with_a_token_round_trips() {
    let request = Request::Register(register_with_token());
    let bytes = request.encode().unwrap();
    let Request::Register(decoded) = Request::decode(&bytes).unwrap() else {
        panic!("a register decodes as a register");
    };
    assert_eq!(decoded.record, record());
    let token = decoded.admission_token.expect("the token is kept");
    assert_eq!(token.as_wire_bytes(), &[TOKEN_FILL; ADMISSION_TOKEN_BYTES]);
}

#[test]
fn a_register_without_a_token_decodes_with_none() {
    let bytes = Request::Register(register()).encode().unwrap();
    let Request::Register(decoded) = Request::decode(&bytes).unwrap() else {
        panic!("a register decodes as a register");
    };
    assert!(decoded.admission_token.is_none());
    assert_eq!(bytes, register_bytes(Vec::new()));
}

#[test]
fn the_token_is_field_two_of_the_register_request() {
    let with_token = Request::Register(register_with_token()).encode().unwrap();
    let without_token = Request::Register(register()).encode().unwrap();
    // The envelope tag and its length byte change; the record bytes are the
    // same, then comes `admission_token` (field 2, tag 0x12, length 32).
    let tail = &with_token[with_token.len() - 34..];
    assert_eq!(&tail[..2], &[0x12, 0x20]);
    assert_eq!(&tail[2..], &[TOKEN_FILL; ADMISSION_TOKEN_BYTES]);
    assert_eq!(with_token.len(), without_token.len() + 34);
}

#[test]
fn a_register_with_a_token_that_is_not_32_bytes_is_invalid_before_the_signature() {
    for length in [1, 16, 31, 33, 64] {
        let bytes = register_bytes(vec![TOKEN_FILL; length]);
        assert_eq!(
            decode_request_error(&bytes),
            MailboxV1Error::FieldLength {
                field: MailboxField::AdmissionToken,
                len: length
            },
            "{length}"
        );
    }
    // A token that no valid request could carry is stopped by the cap first.
    assert!(matches!(
        decode_request_error(&register_bytes(vec![TOKEN_FILL; 1_000])),
        MailboxV1Error::TooLarge { .. }
    ));
}

#[test]
fn a_bad_token_length_is_refused_even_when_the_record_is_the_one_that_fails() {
    // The token is checked with the other fields, so a malformed token and a
    // good record are refused as the token, and a good token with an empty
    // record is refused as the record: the field checks do not hide each other.
    let bytes = request_envelope(wire::mailbox_request::Body::Register(
        wire::RegisterRequest {
            record: Some(wire::RegistrationRecord::default()),
            admission_token: vec![TOKEN_FILL; ADMISSION_TOKEN_BYTES],
        },
    ));
    assert_eq!(
        decode_request_error(&bytes),
        MailboxV1Error::FieldLength {
            field: MailboxField::MailboxPublicKey,
            len: 0
        }
    );
}

#[test]
fn admission_token_bytes_from_wire_refuses_31_and_33_bytes() {
    for length in [0, 31, 33] {
        assert_eq!(
            AdmissionTokenBytes::from_wire(&vec![1; length]).err(),
            Some(MailboxV1Error::FieldLength {
                field: MailboxField::AdmissionToken,
                len: length
            })
        );
    }
    let accepted = AdmissionTokenBytes::from_wire(&[9; ADMISSION_TOKEN_BYTES]).unwrap();
    assert_eq!(accepted.as_wire_bytes(), &[9; ADMISSION_TOKEN_BYTES]);
}

#[test]
fn the_register_request_cap_counts_the_token_field() {
    // The record, the 32 token bytes, and the framing of the envelope field,
    // of `record` and of `admission_token` (12 bytes each at most).
    assert_eq!(
        MAX_REGISTER_REQUEST_BYTES,
        MAX_REGISTRATION_RECORD_BYTES + ADMISSION_TOKEN_BYTES + 3 * 12
    );
    let largest = Request::Register(Register {
        record: RegistrationRecord {
            version: u64::MAX,
            ..record()
        },
        admission_token: Some(token()),
    })
    .encode()
    .unwrap();
    assert!(largest.len() <= MAX_REGISTER_REQUEST_BYTES);
    let padded = [largest.as_slice(), &[0; MAX_REGISTER_REQUEST_BYTES]].concat();
    assert!(matches!(
        decode_request_error(&padded),
        MailboxV1Error::TooLarge { .. }
    ));
}

#[test]
fn the_debug_of_a_register_request_shows_no_token_byte() {
    let message = wire::RegisterRequest {
        record: Some(record().to_wire()),
        admission_token: vec![TOKEN_FILL; ADMISSION_TOKEN_BYTES],
    };
    let request = Request::Register(register_with_token());
    for text in [
        format!("{message:?}"),
        format!("{message:#?}"),
        format!("{request:?}"),
        format!("{request:#?}"),
        format!("{:?}", register_with_token()),
    ] {
        for shown in ["238", "0xee", "0xEE", "ee", "EE"] {
            assert!(!text.contains(shown), "{shown} in {text}");
        }
        assert!(text.contains("has_admission_token: true"), "{text}");
    }
    let without = format!("{:?}", Request::Register(register()));
    assert!(without.contains("has_admission_token: false"), "{without}");
}

#[test]
fn the_registration_record_cap_is_its_138_content_bytes_and_four_field_framings() {
    assert_eq!(MAX_REGISTRATION_RECORD_BYTES, 138 + 4 * 12);
}

#[test]
fn every_field_name_is_shown_as_its_wire_name() {
    for (field, name) in [
        (MailboxField::MailboxId, "mailbox_id"),
        (MailboxField::MailboxPublicKey, "mailbox_public_key"),
        (MailboxField::WritePublicKey, "write_public_key"),
        (MailboxField::Signature, "signature"),
        (MailboxField::ChallengeNonce, "challenge_nonce"),
        (MailboxField::Subject, "subject"),
        (MailboxField::AccountId, "account_id"),
        (MailboxField::Ticket, "ticket"),
        (MailboxField::Record, "record"),
        (MailboxField::AdmissionToken, "admission_token"),
        (MailboxField::Bundle, "bundle"),
        (MailboxField::BlobName, "names"),
        (MailboxField::BlobDigest, "digests"),
    ] {
        assert_eq!(field.to_string(), name);
    }
}
