// SPDX-License-Identifier: AGPL-3.0-only
//! The blob names of `ReadIntroResponse` and the `ConfirmLinkingIntro` request
//! (ADR 0025 §2.8.3, "The confirm"): pinned field numbers, exact lengths, the
//! list rules (1 to 64 names, strictly ascending), the caps and one encoding
//! per value.

use super::*;
use crate::mailbox_v1::{
    MailboxField,
    limits::{
        MAX_BLOB_BYTES, MAX_CONFIRM_LINKING_INTRO_REQUEST_BYTES, MAX_GET_BLOBS,
        MAX_GET_RESPONSE_BLOB_BYTES, MAX_READ_INTRO_RESPONSE_BYTES, MAX_RESPONSE_BYTES,
        MAX_SMALL_RESPONSE_BYTES,
    },
};

/// A raw `ConfirmLinkingIntroRequest` with the given field contents.
fn raw_confirm(account_id: usize, names: Vec<Vec<u8>>, auth_proof: usize, nonce: usize) -> Vec<u8> {
    request_envelope(wire::mailbox_request::Body::ConfirmLinkingIntro(
        wire::ConfirmLinkingIntroRequest {
            account_id: vec![0xB0; account_id],
            names,
            auth_proof: vec![0x99; auth_proof],
            challenge_nonce: vec![8; nonce],
        },
    ))
}

fn raw_names(names: &[IntroBlobName]) -> Vec<Vec<u8>> {
    names.iter().map(|name| name.as_bytes().to_vec()).collect()
}

fn name(first_byte: u8) -> IntroBlobName {
    let mut bytes = [0_u8; INTRO_BLOB_NAME_BYTES];
    bytes[0] = first_byte;
    IntroBlobName::new(bytes)
}

#[test]
fn the_confirm_request_and_response_are_pinned_to_envelope_fields_11_and_13() {
    let request = Request::ConfirmLinkingIntro(confirm_linking_intro())
        .encode()
        .unwrap();
    assert_eq!(request[0], 0x5a);
    assert_eq!(
        Response::ConfirmLinkingIntro.encode().unwrap(),
        [0x6a, 0x00]
    );
}

#[test]
fn the_names_of_a_read_answer_are_field_2_after_the_blobs() {
    let response = Response::ReadIntro {
        blobs: vec![vec![0xC1; 3]],
        names: vec![name(0xD2)],
    };
    let bytes = response.encode().unwrap();
    // Envelope field 8 (39 bytes): blob (field 1, 3 bytes), name (field 2, 32).
    assert_eq!(
        &bytes[..9],
        &[0x42, 39, 0x0a, 3, 0xC1, 0xC1, 0xC1, 0x12, 32]
    );
    assert_eq!(bytes[9], 0xD2);
    assert_eq!(bytes.len(), 2 + 2 + 3 + 2 + INTRO_BLOB_NAME_BYTES);
}

#[test]
fn a_confirm_of_64_names_fits_its_cap_and_roundtrips() {
    let confirm = ConfirmLinkingIntro {
        names: IntroBlobNames::new(ascending_names(MAX_GET_BLOBS)).unwrap(),
        ..confirm_linking_intro()
    };
    let request = Request::ConfirmLinkingIntro(confirm);
    let bytes = request.encode().unwrap();
    assert!(bytes.len() <= MAX_CONFIRM_LINKING_INTRO_REQUEST_BYTES);
    assert_eq!(Request::decode(&bytes), Ok(request));
}

#[test]
fn a_confirm_response_fits_the_small_cap() {
    assert!(Response::ConfirmLinkingIntro.encode().unwrap().len() <= MAX_SMALL_RESPONSE_BYTES);
}

#[test]
fn a_confirm_of_more_than_64_names_is_refused_on_decode() {
    let names = raw_names(&ascending_names(MAX_GET_BLOBS + 1));
    let bytes = raw_confirm(32, names, 64, 32);
    assert!(bytes.len() <= MAX_CONFIRM_LINKING_INTRO_REQUEST_BYTES);
    assert_eq!(
        decode_request_error(&bytes),
        MailboxV1Error::ConfirmNameCount(MAX_GET_BLOBS + 1)
    );
}

#[test]
fn a_confirm_of_no_name_is_refused_on_decode() {
    assert_eq!(
        decode_request_error(&raw_confirm(32, vec![], 64, 32)),
        MailboxV1Error::ConfirmNameCount(0)
    );
}

#[test]
fn a_confirm_with_names_out_of_order_is_refused_on_decode() {
    let names = raw_names(&[name(2), name(1)]);
    assert_eq!(
        decode_request_error(&raw_confirm(32, names, 64, 32)),
        MailboxV1Error::ConfirmNamesNotAscending
    );
}

#[test]
fn a_confirm_that_repeats_a_name_is_refused_on_decode() {
    let names = raw_names(&[name(1), name(2), name(2)]);
    assert_eq!(
        decode_request_error(&raw_confirm(32, names, 64, 32)),
        MailboxV1Error::ConfirmNamesNotAscending
    );
}

#[test]
fn a_confirm_name_must_be_exactly_32_bytes() {
    for length in [0, 31, 33] {
        let names = vec![vec![1_u8; length]];
        assert_eq!(
            decode_request_error(&raw_confirm(32, names, 64, 32)),
            MailboxV1Error::FieldLength {
                field: MailboxField::BlobName,
                len: length
            }
        );
    }
}

#[test]
fn the_other_confirm_fields_must_have_their_exact_lengths() {
    let names = || raw_names(&ascending_names(1));
    let cases = [
        (
            raw_confirm(31, names(), 64, 32),
            MailboxField::AccountId,
            31,
        ),
        (
            raw_confirm(32, names(), 63, 32),
            MailboxField::Signature,
            63,
        ),
        (
            raw_confirm(32, names(), 64, 33),
            MailboxField::ChallengeNonce,
            33,
        ),
    ];
    for (bytes, field, len) in cases {
        assert_eq!(
            decode_request_error(&bytes),
            MailboxV1Error::FieldLength { field, len }
        );
    }
    assert!(Request::decode(&raw_confirm(32, names(), 64, 32)).is_ok());
}

#[test]
fn a_confirm_request_over_its_cap_is_refused_before_protobuf_reads_it() {
    let mut bytes = vec![0xff; MAX_CONFIRM_LINKING_INTRO_REQUEST_BYTES + 1];
    bytes[0] = 0x5a;
    assert_eq!(
        decode_request_error(&bytes),
        MailboxV1Error::TooLarge {
            len: MAX_CONFIRM_LINKING_INTRO_REQUEST_BYTES + 1,
            max: MAX_CONFIRM_LINKING_INTRO_REQUEST_BYTES
        }
    );
}

#[test]
fn a_confirm_request_padded_with_an_unknown_field_is_not_canonical() {
    let mut bytes = Request::ConfirmLinkingIntro(confirm_linking_intro())
        .encode()
        .unwrap();
    bytes.extend_from_slice(&[0x78, 0x01]);
    assert_eq!(decode_request_error(&bytes), MailboxV1Error::NotCanonical);
}

#[test]
fn a_read_answer_needs_one_name_per_blob_on_both_sides() {
    let response = Response::ReadIntro {
        blobs: vec![vec![1; 4], vec![2; 4]],
        names: vec![name(1)],
    };
    let mismatch = MailboxV1Error::NameCountMismatch { blobs: 2, names: 1 };
    assert_eq!(response.encode(), Err(mismatch));
    let bytes = response_envelope(wire::mailbox_response::Body::ReadIntro(
        wire::ReadIntroResponse {
            blobs: vec![vec![1; 4], vec![2; 4]],
            names: vec![vec![1; INTRO_BLOB_NAME_BYTES]],
        },
    ));
    assert_eq!(decode_response_error(&bytes), mismatch);
}

#[test]
fn a_read_answer_name_of_the_wrong_length_is_refused_on_decode() {
    let bytes = response_envelope(wire::mailbox_response::Body::ReadIntro(
        wire::ReadIntroResponse {
            blobs: vec![vec![1; 4]],
            names: vec![vec![1; INTRO_BLOB_NAME_BYTES - 1]],
        },
    ));
    assert_eq!(
        decode_response_error(&bytes),
        MailboxV1Error::FieldLength {
            field: MailboxField::BlobName,
            len: INTRO_BLOB_NAME_BYTES - 1
        }
    );
}

#[test]
fn a_full_read_answer_with_its_names_fits_the_response_cap() {
    // 64 blobs of 16 KiB: both caps of a read reached at once.
    let blob_bytes = MAX_GET_RESPONSE_BLOB_BYTES / MAX_GET_BLOBS;
    assert!(blob_bytes <= MAX_BLOB_BYTES);
    let response = Response::ReadIntro {
        blobs: vec![vec![7; blob_bytes]; MAX_GET_BLOBS],
        names: ascending_names(MAX_GET_BLOBS),
    };
    let bytes = response.encode().unwrap();
    // `MAX_READ_INTRO_RESPONSE_BYTES <= MAX_RESPONSE_BYTES` is checked at
    // compile time in `limits`.
    assert!(bytes.len() <= MAX_READ_INTRO_RESPONSE_BYTES);
    assert!(bytes.len() <= MAX_RESPONSE_BYTES);
    assert_eq!(Response::decode(&bytes), Ok(response));
}

#[test]
fn the_confirm_debug_shows_no_name_nonce_or_proof_byte() {
    let confirm = ConfirmLinkingIntro {
        account_id: [0xEE; ACCOUNT_ID_BYTES],
        names: IntroBlobNames::new(vec![IntroBlobName::new([0xEE; INTRO_BLOB_NAME_BYTES])])
            .unwrap(),
        auth_proof: [0xEE; SIGNATURE_BYTES],
        challenge_nonce: ChallengeNonce::new([0xEE; CHALLENGE_NONCE_BYTES]),
    };
    let text = format!("{confirm:?}");
    assert!(!text.contains("238"), "{text}");
    assert!(text.contains("count: 1"), "{text}");
}

#[test]
fn a_list_of_names_accepts_strictly_ascending_names_only() {
    assert!(IntroBlobNames::new(vec![name(1)]).is_ok());
    assert!(IntroBlobNames::new(ascending_names(MAX_GET_BLOBS)).is_ok());
    assert_eq!(
        IntroBlobNames::new(vec![name(1), name(1)]),
        Err(MailboxV1Error::ConfirmNamesNotAscending)
    );
    assert_eq!(
        IntroBlobNames::new(vec![name(1), name(3), name(2)]),
        Err(MailboxV1Error::ConfirmNamesNotAscending)
    );
}

#[test]
fn the_order_of_names_is_by_every_byte_not_only_the_first() {
    let mut low = [5_u8; INTRO_BLOB_NAME_BYTES];
    let mut high = low;
    low[INTRO_BLOB_NAME_BYTES - 1] = 1;
    high[INTRO_BLOB_NAME_BYTES - 1] = 2;
    let (low, high) = (IntroBlobName::new(low), IntroBlobName::new(high));
    assert!(IntroBlobNames::new(vec![low, high]).is_ok());
    assert_eq!(
        IntroBlobNames::new(vec![high, low]),
        Err(MailboxV1Error::ConfirmNamesNotAscending)
    );
}
