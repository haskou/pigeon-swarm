// SPDX-License-Identifier: AGPL-3.0-only
//! The first byte of a request envelope names its variant and so its size cap,
//! before protobuf reads a field (SL-PS827 item 1; ADR 0025 §2.5): every body
//! tag maps to the cap of its variant, and any other first byte is refused
//! before protobuf runs.

use super::*;
use crate::mailbox_v1::{
    limits::{
        MAX_CONFIRM_INTRO_REQUEST_BYTES, MAX_CONFIRM_LINKING_INTRO_REQUEST_BYTES,
        MAX_CONFIRM_MAILBOX_REQUEST_BYTES, MAX_REQUEST_BYTES,
    },
    request::{body_cap_by_first_byte, first_byte_error},
};

/// A field protobuf skips silently: number 15, varint 1.
const LEADING_UNKNOWN_FIELD: [u8; 2] = [0x78, 0x01];

/// A `ConfirmLinkingIntroRequest` envelope with `names` empty names, the
/// cheapest repeated entry protobuf allocates for (2 bytes on the wire).
fn confirm_with_empty_names(names: usize) -> Vec<u8> {
    request_envelope(wire::mailbox_request::Body::ConfirmLinkingIntro(
        wire::ConfirmLinkingIntroRequest {
            account_id: vec![0xB0; ACCOUNT_ID_BYTES],
            names: vec![Vec::new(); names],
            auth_proof: vec![0x99; SIGNATURE_BYTES],
            challenge_nonce: vec![8; CHALLENGE_NONCE_BYTES],
        },
    ))
}

/// The most empty names that fit the overall cap behind the leading field.
fn names_under_the_overall_cap() -> usize {
    (MAX_REQUEST_BYTES - 256) / 2
}

#[test]
fn every_request_starts_with_the_tag_whose_cap_is_the_cap_of_its_variant() {
    for request in all_requests() {
        let bytes = request.encode().unwrap();
        assert_eq!(
            body_cap_by_first_byte(bytes[0]),
            Some(request.max_encoded_bytes()),
            "{request:?}"
        );
    }
}

#[test]
fn only_the_thirteen_body_tags_name_a_cap() {
    let tags: Vec<u8> = (0..=u8::MAX)
        .filter(|byte| body_cap_by_first_byte(*byte).is_some())
        .collect();
    let expected: Vec<u8> = (1..=13).map(|field| (field << 3) | 2).collect();
    assert_eq!(tags, expected);
}

#[test]
fn the_confirm_tags_name_the_confirm_caps() {
    // ADR 0021 §2.12: field 12 (mailbox confirm) and 13 (intro confirm).
    assert_eq!(
        body_cap_by_first_byte(0x62),
        Some(MAX_CONFIRM_MAILBOX_REQUEST_BYTES)
    );
    assert_eq!(
        body_cap_by_first_byte(0x6a),
        Some(MAX_CONFIRM_INTRO_REQUEST_BYTES)
    );
    assert_eq!(MAX_CONFIRM_MAILBOX_REQUEST_BYTES, 2960);
    assert_eq!(MAX_CONFIRM_INTRO_REQUEST_BYTES, 3004);
}

/// The escape SL-PS827 item 1 names: behind a leading unknown field the
/// confirm cap used to fall back to the overall cap, so protobuf parsed about
/// 131 000 empty names before the field checks refused them. Now the first
/// byte refuses the bytes before protobuf runs.
#[test]
fn a_confirm_behind_a_leading_unknown_field_is_refused_before_protobuf_reads_it() {
    let names = names_under_the_overall_cap();
    let mut bytes = LEADING_UNKNOWN_FIELD.to_vec();
    bytes.extend(confirm_with_empty_names(names));
    assert!(bytes.len() <= MAX_REQUEST_BYTES);
    assert_eq!(decode_request_error(&bytes), MailboxV1Error::NotCanonical);
}

/// Negative control of the test above: the planted bytes are a protobuf
/// message protobuf accepts, names and all, so only the first-byte check can
/// refuse them as `NotCanonical` before the parse. Without that check the
/// field checks would answer with the name count, after the allocation.
#[test]
fn the_planted_confirm_is_valid_protobuf_that_protobuf_would_parse_in_full() {
    let names = names_under_the_overall_cap();
    let mut bytes = LEADING_UNKNOWN_FIELD.to_vec();
    bytes.extend(confirm_with_empty_names(names));
    let parsed = wire::MailboxRequest::decode(bytes.as_slice()).unwrap();
    let Some(wire::mailbox_request::Body::ConfirmLinkingIntro(confirm)) = parsed.body else {
        panic!("protobuf did not keep the confirm body");
    };
    assert_eq!(confirm.names.len(), names);
}

#[test]
fn the_same_confirm_without_the_leading_field_is_refused_by_its_own_cap() {
    let bytes = confirm_with_empty_names(names_under_the_overall_cap());
    assert_eq!(
        decode_request_error(&bytes),
        MailboxV1Error::TooLarge {
            len: bytes.len(),
            max: MAX_CONFIRM_LINKING_INTRO_REQUEST_BYTES
        }
    );
}

#[test]
fn a_valid_request_behind_a_leading_unknown_field_is_refused() {
    for request in all_requests() {
        let mut bytes = LEADING_UNKNOWN_FIELD.to_vec();
        bytes.extend(request.encode().unwrap());
        assert_eq!(
            decode_request_error(&bytes),
            MailboxV1Error::NotCanonical,
            "{request:?}"
        );
    }
}

#[test]
fn a_body_tag_followed_by_bytes_that_are_not_protobuf_is_malformed() {
    // The first byte names a get; the length varint never ends.
    assert_eq!(
        decode_request_error(&[0x12, 0xff]),
        MailboxV1Error::Malformed
    );
}

#[test]
fn a_leading_tag_of_another_field_is_not_canonical_and_any_other_byte_is_malformed() {
    // One-byte tags of field 15 in each wire type protobuf accepts.
    for tag in [0x78, 0x79, 0x7a, 0x7d] {
        assert_eq!(
            first_byte_error(tag),
            MailboxV1Error::NotCanonical,
            "{tag:#x}"
        );
    }
    // Field 0, the group wire types, unused wire types, a multi-byte tag.
    for byte in [0x00, 0x02, 0x7b, 0x7c, 0x7e, 0x7f, 0x80, 0xff] {
        assert_eq!(
            first_byte_error(byte),
            MailboxV1Error::Malformed,
            "{byte:#x}"
        );
    }
    assert_eq!(
        decode_request_error(&[0xff, 0xff]),
        MailboxV1Error::Malformed
    );
}

/// An envelope whose one field is an unknown length-delimited field passes the
/// one-body check; only the first byte refuses it, before protobuf would
/// answer that the body is missing.
#[test]
fn an_envelope_of_one_unknown_field_is_refused_from_its_first_byte() {
    assert_eq!(
        decode_request_error(&[0x7a, 0x00]),
        MailboxV1Error::NotCanonical
    );
    assert_eq!(
        decode_request_error(&[0x7a, 0x02, 0x01, 0x02]),
        MailboxV1Error::NotCanonical
    );
}
