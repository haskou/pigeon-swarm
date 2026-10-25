// SPDX-License-Identifier: AGPL-3.0-only
//! The device-linking messages (ADR 0025 §2.5): pinned field numbers, exact
//! lengths, the caps (checked from the first byte, before protobuf), the
//! `LinkingClose` challenge purpose and one encoding per value.

use super::*;
use crate::mailbox_v1::limits::{
    MAX_CLOSE_LINKING_REQUEST_BYTES, MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES,
    MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES, MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES,
    MAX_SMALL_RESPONSE_BYTES,
};
use crate::mailbox_v1::{ChallengePurpose, MailboxField};

fn field_length(field: MailboxField, len: usize) -> MailboxV1Error {
    MailboxV1Error::FieldLength { field, len }
}

#[test]
fn the_requests_and_responses_are_pinned_to_their_envelope_field_numbers() {
    // Requests 8, 9, 10; responses 10, 11, 12 (ADR 0025 §2.5), wire type 2.
    let first_byte = |request: Request| request.encode().unwrap()[0];
    assert_eq!(
        first_byte(Request::PublishLinkingBundle(linking_bundle())),
        0x42
    );
    assert_eq!(
        first_byte(Request::FetchLinkingBundle(fetch_linking_bundle())),
        0x4a
    );
    assert_eq!(first_byte(Request::CloseLinking(close_linking())), 0x52);
    assert_eq!(
        Response::PublishLinkingBundle.encode().unwrap(),
        [0x52, 0x00]
    );
    assert_eq!(
        Response::FetchLinkingBundle {
            bundle: linking_bundle()
        }
        .encode()
        .unwrap()[0],
        0x5a
    );
    assert_eq!(Response::CloseLinking.encode().unwrap(), [0x62, 0x00]);
}

#[test]
fn a_publish_request_wraps_exactly_the_bundle_bytes() {
    let bytes = Request::PublishLinkingBundle(linking_bundle())
        .encode()
        .unwrap();
    // Envelope field 8 (1 884 bytes), then `bundle` (field 1, 1 881 bytes).
    assert_eq!(&bytes[..7], &[0x42, 0xdc, 0x0e, 0x0a, 0xd9, 0x0e, 0x5a]);
    assert_eq!(bytes.len(), 1 + 2 + 1 + 2 + LINKING_BUNDLE_BYTES);
}

#[test]
fn the_linking_close_challenge_names_purpose_four_and_a_queue_key_subject() {
    let bytes = Request::Challenge(ChallengeRequest::LinkingClose(intro_queue_key()))
        .encode()
        .unwrap();
    assert_eq!(&bytes[..4], &[0x1a, 0x24, 0x08, 0x04]);
    assert_eq!(
        Request::decode(&bytes),
        Ok(Request::Challenge(ChallengeRequest::LinkingClose(
            intro_queue_key()
        )))
    );
}

#[test]
fn a_linking_close_challenge_subject_is_the_queue_key_bytes() {
    let request = ChallengeRequest::LinkingClose(intro_queue_key());
    assert_eq!(request.purpose(), ChallengePurpose::LinkingClose);
    assert_eq!(request.subject(), intro_queue_key().as_bytes());
}

#[test]
fn a_bundle_of_any_other_length_is_refused_on_both_sides() {
    for len in [0, 1, LINKING_BUNDLE_BYTES - 1, LINKING_BUNDLE_BYTES + 1] {
        let request = request_envelope(wire::mailbox_request::Body::PublishLinkingBundle(
            wire::PublishLinkingBundleRequest {
                bundle: vec![1; len],
            },
        ));
        let response = response_envelope(wire::mailbox_response::Body::FetchLinkingBundle(
            wire::FetchLinkingBundleResponse {
                bundle: vec![1; len],
            },
        ));
        assert_eq!(
            decode_request_error(&request),
            field_length(MailboxField::Bundle, len)
        );
        assert_eq!(
            decode_response_error(&response),
            field_length(MailboxField::Bundle, len)
        );
    }
}

#[test]
fn a_fetch_account_id_must_be_exactly_32_bytes() {
    for len in [0, 31, 33] {
        let bytes = request_envelope(wire::mailbox_request::Body::FetchLinkingBundle(
            wire::FetchLinkingBundleRequest {
                account_id: vec![2; len],
            },
        ));
        assert_eq!(
            decode_request_error(&bytes),
            field_length(MailboxField::AccountId, len)
        );
    }
}

#[test]
fn the_close_fields_must_have_their_exact_lengths() {
    let close = |account_id: usize, auth_proof: usize, nonce: usize| {
        request_envelope(wire::mailbox_request::Body::CloseLinking(
            wire::CloseLinkingRequest {
                account_id: vec![2; account_id],
                auth_proof: vec![3; auth_proof],
                challenge_nonce: vec![4; nonce],
            },
        ))
    };
    assert_eq!(
        decode_request_error(&close(31, 64, 32)),
        field_length(MailboxField::AccountId, 31)
    );
    assert_eq!(
        decode_request_error(&close(32, 63, 32)),
        field_length(MailboxField::Signature, 63)
    );
    assert_eq!(
        decode_request_error(&close(32, 64, 33)),
        field_length(MailboxField::ChallengeNonce, 33)
    );
    assert!(Request::decode(&close(32, 64, 32)).is_ok());
}

#[test]
fn every_linking_message_fits_its_cap() {
    let requests = [
        (
            Request::PublishLinkingBundle(linking_bundle()),
            MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES,
        ),
        (
            Request::FetchLinkingBundle(fetch_linking_bundle()),
            MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES,
        ),
        (
            Request::CloseLinking(close_linking()),
            MAX_CLOSE_LINKING_REQUEST_BYTES,
        ),
    ];
    for (request, cap) in requests {
        let bytes = request.encode().unwrap();
        assert!(bytes.len() <= cap, "{} > {cap}", bytes.len());
        assert_eq!(Request::decode(&bytes), Ok(request));
    }
    let fetch = Response::FetchLinkingBundle {
        bundle: linking_bundle(),
    };
    let bytes = fetch.encode().unwrap();
    assert!(bytes.len() <= MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES);
    for empty in [Response::PublishLinkingBundle, Response::CloseLinking] {
        assert!(empty.encode().unwrap().len() <= MAX_SMALL_RESPONSE_BYTES);
    }
}

#[test]
fn a_publish_request_over_its_cap_is_refused_before_protobuf_reads_it() {
    // Not protobuf past the first byte: a parse would say `Malformed`.
    let mut bytes = vec![0xff; MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES + 1];
    bytes[0] = 0x42;
    assert_eq!(
        decode_request_error(&bytes),
        MailboxV1Error::TooLarge {
            len: MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES + 1,
            max: MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES
        }
    );
}

#[test]
fn a_fetch_and_a_close_request_over_their_caps_are_refused_before_protobuf_reads_them() {
    for (tag, cap) in [
        (0x4a_u8, MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES),
        (0x52, MAX_CLOSE_LINKING_REQUEST_BYTES),
    ] {
        let mut bytes = vec![0xff; cap + 1];
        bytes[0] = tag;
        assert_eq!(
            decode_request_error(&bytes),
            MailboxV1Error::TooLarge {
                len: cap + 1,
                max: cap
            }
        );
    }
}

#[test]
fn a_fetch_response_over_its_cap_is_refused_before_protobuf_reads_it() {
    let mut bytes = vec![0xff; MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES + 1];
    bytes[0] = 0x5a;
    assert_eq!(
        decode_response_error(&bytes),
        MailboxV1Error::TooLarge {
            len: MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES + 1,
            max: MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES
        }
    );
}

#[test]
fn a_publish_request_padded_with_unknown_fields_is_refused_by_its_own_cap() {
    let mut bytes = Request::PublishLinkingBundle(linking_bundle())
        .encode()
        .unwrap();
    bytes.extend_from_slice(&[0x7a, 0x80, 0x01]);
    bytes.extend_from_slice(&[0; 128]);
    assert!(bytes.len() > MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES);
    assert_eq!(
        decode_request_error(&bytes),
        MailboxV1Error::TooLarge {
            len: bytes.len(),
            max: MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES
        }
    );
}

#[test]
fn a_close_request_padded_with_a_small_unknown_field_is_not_canonical() {
    let mut bytes = Request::CloseLinking(close_linking()).encode().unwrap();
    bytes.extend_from_slice(&[0x78, 0x01]);
    assert_eq!(decode_request_error(&bytes), MailboxV1Error::NotCanonical);
}

#[test]
fn a_second_body_after_a_linking_request_is_refused() {
    // A close request is 137 bytes, inside its cap of 176; a fetch request
    // appended makes 173 bytes with two bodies. The last body wins in
    // protobuf, and the cap of that variant (56) stops it.
    let mut bytes = Request::CloseLinking(close_linking()).encode().unwrap();
    bytes.extend(
        Request::FetchLinkingBundle(fetch_linking_bundle())
            .encode()
            .unwrap(),
    );
    assert_eq!(
        decode_request_error(&bytes),
        MailboxV1Error::TooLarge {
            len: bytes.len(),
            max: MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES
        }
    );
}

#[test]
fn a_bundle_far_past_its_length_is_refused_by_the_cap_not_by_its_length() {
    let request = request_envelope(wire::mailbox_request::Body::PublishLinkingBundle(
        wire::PublishLinkingBundleRequest {
            bundle: vec![1; 4096],
        },
    ));
    assert_eq!(
        decode_request_error(&request),
        MailboxV1Error::TooLarge {
            len: request.len(),
            max: MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES
        }
    );
}

#[test]
fn an_empty_linking_request_envelope_is_refused_by_length() {
    // The tag with a zero-length body: a bundle of 0 bytes.
    assert_eq!(
        decode_request_error(&[0x42, 0x00]),
        field_length(MailboxField::Bundle, 0)
    );
}

#[test]
fn the_debug_of_a_bundle_shows_its_length_and_no_byte() {
    assert_eq!(
        format!("{:?}", linking_bundle()),
        "LinkingBundleBytes { len: 1881, .. }"
    );
    assert_eq!(
        format!("{:?}", Request::PublishLinkingBundle(linking_bundle())),
        "PublishLinkingBundle(LinkingBundleBytes { len: 1881, .. })"
    );
    assert_eq!(
        format!(
            "{:?}",
            Response::FetchLinkingBundle {
                bundle: linking_bundle()
            }
        ),
        "FetchLinkingBundle { bundle: LinkingBundleBytes { len: 1881, .. } }"
    );
}

#[test]
fn the_debug_of_a_fetch_or_close_request_shows_no_account_or_proof_byte() {
    assert_eq!(
        format!("{:?}", fetch_linking_bundle()),
        "FetchLinkingBundle { .. }"
    );
    assert_eq!(
        format!("{:?}", close_linking()),
        "CloseLinking { challenge_nonce: ChallengeNonce(08080808..), .. }"
    );
}
