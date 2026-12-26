// SPDX-License-Identifier: AGPL-3.0-only
//! Exact lengths, key type bytes, the device id as received, and the
//! challenge purposes (ADR 0021 §2.3, §2.4, §2.7).

use super::*;
use crate::mailbox_v1::{ChallengePurpose, MailboxField};

fn length_error(field: MailboxField, len: usize) -> MailboxV1Error {
    MailboxV1Error::FieldLength { field, len }
}

#[test]
fn a_put_mailbox_id_must_be_exactly_32_bytes() {
    for len in [0, 31, 33] {
        assert_eq!(
            decode_request_error(&raw_put(len, SIGNATURE_BYTES)),
            length_error(MailboxField::MailboxId, len)
        );
    }
}

#[test]
fn a_put_signature_must_be_exactly_64_bytes() {
    for len in [0, 63, 65] {
        assert_eq!(
            decode_request_error(&raw_put(MAILBOX_ID_BYTES, len)),
            length_error(MailboxField::Signature, len)
        );
    }
}

#[test]
fn a_get_proof_and_nonce_must_have_their_exact_lengths() {
    let raw = |proof: usize, nonce: usize| {
        request_envelope(wire::mailbox_request::Body::Get(wire::GetRequest {
            mailbox_id: vec![7; 32],
            auth_proof: vec![5; proof],
            challenge_nonce: vec![8; nonce],
        }))
    };
    assert_eq!(
        decode_request_error(&raw(65, 32)),
        length_error(MailboxField::Signature, 65)
    );
    assert_eq!(
        decode_request_error(&raw(64, 31)),
        length_error(MailboxField::ChallengeNonce, 31)
    );
}

fn raw_record(mailbox_key: Vec<u8>, write_key: Vec<u8>, signature: usize) -> Vec<u8> {
    wire::RegistrationRecord {
        mailbox_public_key: mailbox_key,
        version: 1,
        write_public_key: write_key,
        signature: vec![3; signature],
    }
    .encode_to_vec()
}

#[test]
fn a_record_key_of_the_wrong_length_is_refused() {
    assert_eq!(
        RegistrationRecord::decode(&raw_record(vec![5; 32], curve_key(2).to_vec(), 64)),
        Err(length_error(MailboxField::MailboxPublicKey, 32))
    );
    assert_eq!(
        RegistrationRecord::decode(&raw_record(curve_key(1).to_vec(), vec![5; 34], 64)),
        Err(length_error(MailboxField::WritePublicKey, 34))
    );
    assert_eq!(
        RegistrationRecord::decode(&raw_record(
            curve_key(1).to_vec(),
            curve_key(2).to_vec(),
            63
        )),
        Err(length_error(MailboxField::Signature, 63))
    );
}

#[test]
fn a_record_key_without_the_curve25519_type_byte_is_refused() {
    let mut bad = curve_key(1);
    bad[0] = 0x06;
    assert_eq!(
        RegistrationRecord::decode(&raw_record(bad.to_vec(), curve_key(2).to_vec(), 64)),
        Err(MailboxV1Error::InvalidKeyType(
            MailboxField::MailboxPublicKey
        ))
    );
    assert_eq!(
        RegistrationRecord::decode(&raw_record(curve_key(1).to_vec(), bad.to_vec(), 64)),
        Err(MailboxV1Error::InvalidKeyType(MailboxField::WritePublicKey))
    );
}

#[test]
fn a_register_request_without_a_record_is_refused() {
    let bytes = request_envelope(wire::mailbox_request::Body::Register(
        wire::RegisterRequest {
            record: None,
            admission_token: Vec::new(),
        },
    ));
    assert_eq!(
        decode_request_error(&bytes),
        MailboxV1Error::Missing(MailboxField::Record)
    );
}

#[test]
fn a_register_request_with_an_empty_record_is_refused_by_length() {
    let bytes = request_envelope(wire::mailbox_request::Body::Register(
        wire::RegisterRequest {
            record: Some(wire::RegistrationRecord::default()),
            admission_token: Vec::new(),
        },
    ));
    assert_eq!(
        decode_request_error(&bytes),
        length_error(MailboxField::MailboxPublicKey, 0)
    );
}

fn intro_bodies(device_id: u32) -> [Vec<u8>; 3] {
    use wire::mailbox_request::Body;
    [
        request_envelope(Body::ReserveIntro(wire::ReserveIntroRequest {
            account_id: vec![0xA0; 32],
            device_id,
        })),
        request_envelope(Body::PutIntro(wire::PutIntroRequest {
            account_id: vec![0xA0; 32],
            device_id,
            ticket: vec![6; 32],
            blob: vec![1; 8],
        })),
        request_envelope(Body::ReadIntro(wire::ReadIntroRequest {
            account_id: vec![0xA0; 32],
            device_id,
            auth_proof: vec![7; 64],
            challenge_nonce: vec![8; 32],
        })),
    ]
}

#[test]
fn a_device_id_is_checked_as_received_before_narrowing() {
    // 256 wraps to 0 and 257 wraps to 1 if narrowed first.
    for device_id in [0, 128, 255, 256, 257, u32::MAX] {
        for bytes in intro_bodies(device_id) {
            assert_eq!(
                decode_request_error(&bytes),
                MailboxV1Error::InvalidDeviceId(device_id)
            );
        }
    }
}

#[test]
fn the_device_ids_one_and_127_are_accepted() {
    for device_id in [1, 127] {
        for bytes in intro_bodies(device_id) {
            assert!(Request::decode(&bytes).is_ok(), "{device_id}");
        }
    }
}

#[test]
fn intro_account_ticket_and_proof_lengths_are_exact() {
    use wire::mailbox_request::Body;
    let account = request_envelope(Body::ReserveIntro(wire::ReserveIntroRequest {
        account_id: vec![0xA0; 31],
        device_id: 3,
    }));
    assert_eq!(
        decode_request_error(&account),
        length_error(MailboxField::AccountId, 31)
    );
    let ticket = request_envelope(Body::PutIntro(wire::PutIntroRequest {
        account_id: vec![0xA0; 32],
        device_id: 3,
        ticket: vec![6; 33],
        blob: vec![1; 8],
    }));
    assert_eq!(
        decode_request_error(&ticket),
        length_error(MailboxField::Ticket, 33)
    );
    let proof = request_envelope(Body::ReadIntro(wire::ReadIntroRequest {
        account_id: vec![0xA0; 32],
        device_id: 3,
        auth_proof: vec![7; 65],
        challenge_nonce: vec![8; 32],
    }));
    assert_eq!(
        decode_request_error(&proof),
        length_error(MailboxField::Signature, 65)
    );
}

fn raw_challenge(purpose: i32, subject: usize) -> Vec<u8> {
    request_envelope(wire::mailbox_request::Body::Challenge(
        wire::ChallengeRequest {
            purpose,
            subject: vec![9; subject],
        },
    ))
}

#[test]
fn a_challenge_request_for_the_intro_ticket_purpose_is_refused() {
    let bytes = raw_challenge(wire::ChallengePurpose::IntroTicket as i32, 32);
    assert_eq!(
        decode_request_error(&bytes),
        MailboxV1Error::TicketPurposeNotRequestable
    );
}

#[test]
fn a_challenge_request_with_an_unknown_or_unspecified_purpose_is_refused() {
    for purpose in [0, 6, 99, -1] {
        assert_eq!(
            decode_request_error(&raw_challenge(purpose, 32)),
            MailboxV1Error::UnknownPurpose(purpose)
        );
    }
}

#[test]
fn a_challenge_subject_must_be_exactly_32_bytes() {
    for purpose in [
        wire::ChallengePurpose::MailboxRead,
        wire::ChallengePurpose::IntroRead,
        wire::ChallengePurpose::LinkingClose,
        wire::ChallengePurpose::NetworkAccess,
    ] {
        assert_eq!(
            decode_request_error(&raw_challenge(purpose as i32, 31)),
            length_error(MailboxField::Subject, 31)
        );
    }
}

#[test]
fn the_requestable_purposes_are_everything_but_the_intro_ticket() {
    assert!(ChallengePurpose::MailboxRead.is_requestable());
    assert!(ChallengePurpose::IntroRead.is_requestable());
    assert!(ChallengePurpose::LinkingClose.is_requestable());
    assert!(ChallengePurpose::NetworkAccess.is_requestable());
    assert!(!ChallengePurpose::IntroTicket.is_requestable());
    assert_eq!(
        ChallengeRequest::MailboxRead(mailbox_id()).purpose(),
        ChallengePurpose::MailboxRead
    );
    assert_eq!(
        ChallengeRequest::IntroRead(intro_queue_key()).purpose(),
        ChallengePurpose::IntroRead
    );
}

#[test]
fn error_codes_are_known_ones_and_key_conflict_is_gone() {
    use wire::mailbox_response::Body;
    for code in [0, 5, 7, 99] {
        let bytes = response_envelope(Body::Error(wire::ErrorResponse { code }));
        assert_eq!(
            decode_response_error(&bytes),
            MailboxV1Error::UnknownErrorCode(code)
        );
    }
    let unspecified = Response::Error(wire::ErrorCode::Unspecified);
    assert_eq!(
        unspecified.encode(),
        Err(MailboxV1Error::UnknownErrorCode(0))
    );
}

#[test]
fn a_challenge_response_nonce_and_a_ticket_must_be_exactly_32_bytes() {
    use wire::mailbox_response::Body;
    let nonce = response_envelope(Body::Challenge(wire::ChallengeResponse {
        nonce: vec![1; 31],
    }));
    assert_eq!(
        decode_response_error(&nonce),
        length_error(MailboxField::ChallengeNonce, 31)
    );
    let ticket = response_envelope(Body::ReserveIntro(wire::ReserveIntroResponse {
        ticket: vec![1; 33],
    }));
    assert_eq!(
        decode_response_error(&ticket),
        length_error(MailboxField::Ticket, 33)
    );
}

#[test]
fn an_envelope_without_a_body_is_refused() {
    assert_eq!(decode_request_error(&[]), MailboxV1Error::MissingBody);
    assert_eq!(decode_response_error(&[]), MailboxV1Error::MissingBody);
}

#[test]
fn bytes_that_are_not_protobuf_are_malformed() {
    assert_eq!(
        decode_request_error(&[0xff, 0xff]),
        MailboxV1Error::Malformed
    );
}
