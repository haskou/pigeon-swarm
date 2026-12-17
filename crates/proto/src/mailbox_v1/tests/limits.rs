// SPDX-License-Identifier: AGPL-3.0-only
//! Size caps and blob limits: nothing is parsed above a cap, and the largest
//! legal message of every kind fits its cap (ADR 0021 §2.3, §2.5, §2.7).

use super::*;
use crate::mailbox_v1::limits::{
    MAX_BLOB_BYTES, MAX_CHALLENGE_REQUEST_BYTES, MAX_GET_BLOBS, MAX_GET_REQUEST_BYTES,
    MAX_PUT_INTRO_REQUEST_BYTES, MAX_PUT_REQUEST_BYTES, MAX_READ_INTRO_REQUEST_BYTES,
    MAX_REGISTER_REQUEST_BYTES, MAX_REGISTRATION_RECORD_BYTES, MAX_REQUEST_BYTES,
    MAX_RESERVE_INTRO_REQUEST_BYTES, MAX_RESPONSE_BYTES, MAX_SMALL_RESPONSE_BYTES,
};

#[test]
fn a_request_over_the_overall_cap_is_refused_before_it_is_parsed() {
    // Not protobuf at all: a parse would say `Malformed`.
    let bytes = vec![0xff; MAX_REQUEST_BYTES + 1];
    assert_eq!(
        decode_request_error(&bytes),
        MailboxV1Error::TooLarge {
            len: MAX_REQUEST_BYTES + 1,
            max: MAX_REQUEST_BYTES
        }
    );
}

#[test]
fn a_response_over_the_overall_cap_is_refused_before_it_is_parsed() {
    let bytes = vec![0xff; MAX_RESPONSE_BYTES + 1];
    assert_eq!(
        decode_response_error(&bytes),
        MailboxV1Error::TooLarge {
            len: MAX_RESPONSE_BYTES + 1,
            max: MAX_RESPONSE_BYTES
        }
    );
}

#[test]
fn a_record_over_its_cap_is_refused_before_it_is_parsed() {
    let bytes = vec![0xff; MAX_REGISTRATION_RECORD_BYTES + 1];
    assert_eq!(
        RegistrationRecord::decode(&bytes),
        Err(MailboxV1Error::TooLarge {
            len: MAX_REGISTRATION_RECORD_BYTES + 1,
            max: MAX_REGISTRATION_RECORD_BYTES
        })
    );
}

#[test]
fn a_small_request_padded_with_unknown_fields_is_refused_by_its_own_cap() {
    // A valid `Challenge` followed by an unknown bytes field (number 15): the
    // overall cap passes and protobuf skips the field, so only the cap of the
    // variant stops it.
    let mut bytes = Request::Challenge(ChallengeRequest::MailboxRead(mailbox_id()))
        .encode()
        .unwrap();
    bytes.extend_from_slice(&[0x7a, 0x80, 0x01]);
    bytes.extend_from_slice(&[0; 128]);
    assert!(bytes.len() > MAX_CHALLENGE_REQUEST_BYTES);
    assert_eq!(
        decode_request_error(&bytes),
        MailboxV1Error::TooLarge {
            len: bytes.len(),
            max: MAX_CHALLENGE_REQUEST_BYTES
        }
    );
}

#[test]
fn a_small_response_padded_with_an_unknown_field_inside_its_body_is_refused_by_its_own_cap() {
    // The one body of the envelope is a put response that holds an unknown
    // bytes field (number 15) of 128 bytes: the one-body check and protobuf
    // pass it, so only the cap of the variant stops it.
    let mut inner = vec![0x7a, 0x80, 0x01];
    inner.extend_from_slice(&[0; 128]);
    let mut bytes = vec![0x0a, 0x83, 0x01];
    bytes.extend_from_slice(&inner);
    assert_eq!(
        decode_response_error(&bytes),
        MailboxV1Error::TooLarge {
            len: bytes.len(),
            max: MAX_SMALL_RESPONSE_BYTES
        }
    );
}

#[test]
fn the_largest_legal_request_of_every_kind_fits_its_cap() {
    let largest = u64::MAX;
    let cases: [(Request, usize); 7] = [
        (
            Request::Put(Put {
                blob: vec![1; MAX_BLOB_BYTES],
                replica: true,
                proof: WriteProof {
                    timestamp_ms: largest,
                    signature: [0xFF; SIGNATURE_BYTES],
                },
                ..put()
            }),
            MAX_PUT_REQUEST_BYTES,
        ),
        (
            Request::PutIntro(PutIntro {
                blob: vec![1; MAX_BLOB_BYTES],
                device_id: 127,
                ..put_intro()
            }),
            MAX_PUT_INTRO_REQUEST_BYTES,
        ),
        (Request::Get(get()), MAX_GET_REQUEST_BYTES),
        (
            Request::Challenge(ChallengeRequest::IntroRead(intro_queue_key())),
            MAX_CHALLENGE_REQUEST_BYTES,
        ),
        (
            Request::Register(Register {
                record: RegistrationRecord {
                    version: largest,
                    ..record()
                },
                admission_token: Some(token()),
            }),
            MAX_REGISTER_REQUEST_BYTES,
        ),
        (
            Request::ReserveIntro(ReserveIntro {
                device_id: 127,
                ..reserve_intro()
            }),
            MAX_RESERVE_INTRO_REQUEST_BYTES,
        ),
        (
            Request::ReadIntro(ReadIntro {
                device_id: 127,
                ..read_intro()
            }),
            MAX_READ_INTRO_REQUEST_BYTES,
        ),
    ];
    for (request, cap) in cases {
        let bytes = request.encode().unwrap();
        assert!(bytes.len() <= cap, "{} > {cap}", bytes.len());
        assert!(bytes.len() <= MAX_REQUEST_BYTES);
        assert_decodes_to(&bytes, &request);
    }
}

#[test]
fn the_largest_legal_record_fits_its_cap() {
    let bytes = RegistrationRecord {
        version: u64::MAX,
        ..record()
    }
    .encode();
    assert!(bytes.len() <= MAX_REGISTRATION_RECORD_BYTES);
}

#[test]
fn the_largest_legal_small_responses_fit_their_cap() {
    let largest = [
        Response::TimestampRefused {
            node_time_ms: u64::MAX,
        },
        Response::Challenge { nonce: nonce() },
        Response::ReserveIntro {
            ticket: IntroTicket::new([0xFF; INTRO_TICKET_BYTES]),
        },
        Response::Error(wire::ErrorCode::RegistrationClosed),
        Response::Put,
    ];
    for response in largest {
        let bytes = response.encode().unwrap();
        assert!(bytes.len() <= MAX_SMALL_RESPONSE_BYTES, "{response:?}");
        assert_eq!(Response::decode(&bytes), Ok(response));
    }
}

#[test]
fn four_maximum_blobs_fit_a_blob_response_exactly() {
    for response in [
        Response::Get {
            blobs: vec![vec![1; MAX_BLOB_BYTES]; 4],
        },
        Response::ReadIntro {
            blobs: vec![vec![1; MAX_BLOB_BYTES]; 4],
            names: vec![IntroBlobName::new([2; INTRO_BLOB_NAME_BYTES]); 4],
        },
    ] {
        let bytes = response.encode().unwrap();
        assert!(bytes.len() <= MAX_RESPONSE_BYTES);
        assert_eq!(Response::decode(&bytes), Ok(response));
    }
}

#[test]
fn a_blob_must_be_between_one_byte_and_the_maximum() {
    for (blob, error) in [
        (vec![], MailboxV1Error::EmptyBlob),
        (
            vec![0; MAX_BLOB_BYTES + 1],
            MailboxV1Error::BlobTooLarge(MAX_BLOB_BYTES + 1),
        ),
    ] {
        assert_eq!(
            Request::Put(Put {
                blob: blob.clone(),
                ..put()
            })
            .encode(),
            Err(error)
        );
        assert_eq!(
            Request::PutIntro(PutIntro {
                blob,
                ..put_intro()
            })
            .encode(),
            Err(error)
        );
    }
}

#[test]
fn an_empty_blob_on_the_wire_is_refused_on_decode() {
    let bytes = request_envelope(wire::mailbox_request::Body::PutIntro(
        wire::PutIntroRequest {
            account_id: vec![0xA0; 32],
            device_id: 3,
            ticket: vec![6; 32],
            blob: vec![],
        },
    ));
    assert_eq!(decode_request_error(&bytes), MailboxV1Error::EmptyBlob);
}

#[test]
fn a_blob_response_is_limited_in_count_and_total_size() {
    for make in [
        |blobs| Response::Get { blobs },
        |blobs: Vec<Vec<u8>>| Response::ReadIntro {
            names: vec![IntroBlobName::new([2; INTRO_BLOB_NAME_BYTES]); blobs.len()],
            blobs,
        },
    ] {
        assert_eq!(
            make(vec![vec![1_u8]; MAX_GET_BLOBS + 1]).encode(),
            Err(MailboxV1Error::TooManyBlobs(MAX_GET_BLOBS + 1))
        );
        assert_eq!(
            make(vec![vec![1_u8; MAX_BLOB_BYTES]; 5]).encode(),
            Err(MailboxV1Error::ResponseBlobsTooLarge(5 * MAX_BLOB_BYTES))
        );
    }
}

#[test]
fn a_blob_response_with_too_many_blobs_on_the_wire_is_refused_on_decode() {
    let bytes = response_envelope(wire::mailbox_response::Body::ReadIntro(
        wire::ReadIntroResponse {
            blobs: vec![vec![1_u8]; MAX_GET_BLOBS + 1],
            names: vec![vec![2_u8; INTRO_BLOB_NAME_BYTES]; MAX_GET_BLOBS + 1],
        },
    ));
    assert_eq!(
        decode_response_error(&bytes),
        MailboxV1Error::TooManyBlobs(MAX_GET_BLOBS + 1)
    );
}
