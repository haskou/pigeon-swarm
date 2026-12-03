// SPDX-License-Identifier: AGPL-3.0-only
//! The body is the one field of a request envelope, checked before protobuf
//! runs: a protobuf `oneof` keeps the last body it reads, so a short body
//! under a large cap followed by a second body would make protobuf allocate
//! for the second one first.

use super::*;
use crate::mailbox_v1::{limits::MAX_PUT_INTRO_REQUEST_BYTES, request::check_one_body_field};

/// A trailing `ConfirmLinkingIntroRequest` body of `names` empty names.
fn trailing_confirm(names: usize) -> Vec<u8> {
    request_envelope(wire::mailbox_request::Body::ConfirmLinkingIntro(
        wire::ConfirmLinkingIntroRequest {
            account_id: vec![0xB0; ACCOUNT_ID_BYTES],
            names: vec![Vec::new(); names],
            auth_proof: vec![0x99; SIGNATURE_BYTES],
            challenge_nonce: vec![8; CHALLENGE_NONCE_BYTES],
        },
    ))
}

/// A put and a put intro, each a short body under its large cap, followed
/// by a confirm body that fills the rest of the smaller of the two caps.
fn short_bodies_with_a_trailing_confirm() -> Vec<(Request, Vec<u8>, usize)> {
    let names = (MAX_PUT_INTRO_REQUEST_BYTES - 1024) / 2;
    [Request::Put(put()), Request::PutIntro(put_intro())]
        .into_iter()
        .map(|request| {
            let mut bytes = request.encode().unwrap();
            bytes.extend(trailing_confirm(names));
            assert!(bytes.len() <= request.max_encoded_bytes(), "{request:?}");
            (request, bytes, names)
        })
        .collect()
}

#[test]
fn a_short_body_followed_by_a_confirm_body_is_refused_before_protobuf_reads_it() {
    for (request, bytes, _) in short_bodies_with_a_trailing_confirm() {
        assert_eq!(
            decode_request_error(&bytes),
            MailboxV1Error::NotCanonical,
            "{request:?}"
        );
    }
}

/// Negative control of the test above: protobuf alone keeps the trailing
/// confirm body, every name allocated, so only the check before it refuses
/// these bytes.
#[test]
fn protobuf_alone_keeps_the_trailing_confirm_body_with_all_its_names() {
    for (request, bytes, names) in short_bodies_with_a_trailing_confirm() {
        let parsed = wire::MailboxRequest::decode(bytes.as_slice()).unwrap();
        let Some(wire::mailbox_request::Body::ConfirmLinkingIntro(confirm)) = parsed.body else {
            panic!("protobuf did not keep the last body after {request:?}");
        };
        assert_eq!(confirm.names.len(), names);
    }
}

#[test]
fn every_request_whose_body_is_its_one_field_is_accepted() {
    for request in all_requests() {
        let bytes = request.encode().unwrap();
        assert_eq!(check_one_body_field(&bytes), Ok(()), "{request:?}");
        assert_eq!(Request::decode(&bytes), Ok(request));
    }
}

#[test]
fn a_body_one_byte_short_is_malformed() {
    let bytes = Request::Put(put()).encode().unwrap();

    assert_eq!(
        decode_request_error(&bytes[..bytes.len() - 1]),
        MailboxV1Error::Malformed
    );
}

#[test]
fn an_overlong_length_varint_is_not_canonical() {
    // A fetch body of 34 bytes: length 0x22, spelled 0xA2 0x00.
    let bytes = Request::FetchLinkingBundle(fetch_linking_bundle())
        .encode()
        .unwrap();
    assert_eq!(bytes[1], 0x22);
    let mut overlong = vec![bytes[0], 0xA2, 0x00];
    overlong.extend_from_slice(&bytes[2..]);
    assert_eq!(
        decode_request_error(&overlong),
        MailboxV1Error::NotCanonical
    );
}
