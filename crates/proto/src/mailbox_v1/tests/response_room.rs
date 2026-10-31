// SPDX-License-Identifier: AGPL-3.0-only
//! PS-834, criterion 3: does a trailing body after a first byte that names a
//! small response get more room than a canonical response?
//!
//! `Response::decode` takes no cap from the first byte except for the fetch
//! linking bundle (envelope field 11, [`FETCH_TAG`]): every other first byte
//! gets [`MAX_RESPONSE_BYTES`], the cap of the largest canonical response
//! (a `Get`), and the variant's own cap is checked after protobuf. So the
//! room a second body gets depends on the first byte only, and is the room a
//! single body of any kind already has; after a fetch response, only the few
//! bytes of slack of its cap are left. These tests pin that, with the
//! number of blobs protobuf allocated as the measure, so the one-body check
//! of the requests is not needed on the response side. If a cap by first
//! byte is ever added for responses, the first test fails and the check has
//! to follow.

use super::*;
use crate::limits::MAX_RESPONSE_BYTES;
use crate::mailbox_v1::MailboxField;
use crate::mailbox_v1::limits::MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES;

/// The envelope tag of the fetch linking bundle response (field 11, wire
/// type 2), the one first byte that has a cap of its own.
const FETCH_TAG: u8 = (11 << 3) | 2;

/// A `GetResponse` envelope of `blobs` empty blobs, two bytes each.
fn get_with_empty_blobs(blobs: usize) -> Vec<u8> {
    response_envelope(wire::mailbox_response::Body::Get(wire::GetResponse {
        blobs: vec![Vec::new(); blobs],
    }))
}

/// The encoded length of [`get_with_empty_blobs`]: the tag, the length varint
/// of the body and the body.
fn get_len(blobs: usize) -> usize {
    let body = 2 * blobs;
    let varint = body.bit_width().div_ceil(7).max(1);
    1 + varint as usize + body
}

/// The most empty blobs a `GetResponse` envelope can hold after `leading`
/// bytes while the whole message stays within `cap`.
fn empty_blobs_that_fit(leading: usize, cap: usize) -> usize {
    let mut blobs = (cap - leading) / 2;
    while leading + get_len(blobs) > cap {
        blobs -= 1;
    }
    assert_eq!(get_with_empty_blobs(blobs).len(), get_len(blobs));
    blobs
}

/// Responses whose first byte is not [`FETCH_TAG`].
fn small_first_bodies() -> Vec<Response> {
    all_responses()
        .into_iter()
        .filter(|response| response.encode().unwrap()[0] != FETCH_TAG)
        .filter(|response| !matches!(response, Response::Get { .. } | Response::ReadIntro { .. }))
        .collect()
}

#[test]
fn a_trailing_body_after_a_small_response_gets_the_room_of_a_single_get_and_no_more() {
    let single_blobs = empty_blobs_that_fit(0, MAX_RESPONSE_BYTES);
    assert!(single_blobs > 100_000, "{single_blobs} empty blobs");
    let single = get_with_empty_blobs(single_blobs);
    let single_error = decode_response_error(&single);
    assert_eq!(single_error, MailboxV1Error::TooManyBlobs(single_blobs));

    let first_bodies = small_first_bodies();
    assert!(first_bodies.len() >= 8, "{first_bodies:?}");
    for first in first_bodies {
        let leading = first.encode().unwrap();
        let blobs = empty_blobs_that_fit(leading.len(), MAX_RESPONSE_BYTES);
        let mut bytes = leading.clone();
        bytes.extend(get_with_empty_blobs(blobs));
        assert!(bytes.len() <= MAX_RESPONSE_BYTES);
        // Protobuf read the whole trailing body: the room was real ...
        let parsed = wire::MailboxResponse::decode(bytes.as_slice()).unwrap();
        let Some(wire::mailbox_response::Body::Get(get)) = parsed.body else {
            panic!("protobuf did not keep the trailing body after {first:?}");
        };
        assert_eq!(get.blobs.len(), blobs);
        // ... and it is the room of a single body: the decoder gets as far as
        // the variant check, and it ends at the same cap.
        assert_eq!(
            decode_response_error(&bytes),
            MailboxV1Error::TooManyBlobs(blobs),
            "{first:?}"
        );
        assert!(
            blobs + leading.len() / 2 + 1 >= single_blobs,
            "{first:?}: {blobs} blobs against {single_blobs} for a single body"
        );
        bytes.extend(get_with_empty_blobs(1));
        assert!(matches!(
            decode_response_error(&bytes),
            MailboxV1Error::TooLarge {
                max: MAX_RESPONSE_BYTES,
                ..
            }
        ));
    }
}

#[test]
fn a_single_small_response_with_an_oversize_field_already_gets_the_overall_cap() {
    // The first byte of a challenge response does not give it the small cap
    // before protobuf: a nonce of 1 MiB is read whole and refused by its
    // exact length afterwards, so a trailing body gains nothing here.
    let nonce_bytes = 1024 * 1024;
    let bytes = response_envelope(wire::mailbox_response::Body::Challenge(
        wire::ChallengeResponse {
            nonce: vec![0; nonce_bytes],
        },
    ));
    assert!(bytes.len() <= MAX_RESPONSE_BYTES);
    assert_eq!(
        decode_response_error(&bytes),
        MailboxV1Error::FieldLength {
            field: MailboxField::ChallengeNonce,
            len: nonce_bytes,
        }
    );
}

#[test]
fn a_trailing_body_after_a_fetch_linking_bundle_response_gets_only_the_slack_of_its_cap() {
    let fetch = Response::FetchLinkingBundle {
        bundle: linking_bundle(),
    }
    .encode()
    .unwrap();
    assert_eq!(fetch[0], FETCH_TAG);
    // The cap is a round ceiling over the canonical size: the slack is all the
    // room a second body has, a few bytes and not a protocol's worth.
    let slack = MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES - fetch.len();
    assert!(slack < 32, "{slack} bytes of slack");
    let blobs = empty_blobs_that_fit(fetch.len(), MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES);
    assert!(blobs < 16, "{blobs} empty blobs");
    let mut within = fetch.clone();
    within.extend(get_with_empty_blobs(blobs));
    assert!(within.len() <= MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES);
    // Past the slack the cap of the first byte refuses before protobuf runs.
    let mut over = within.clone();
    over.extend(get_with_empty_blobs(1));
    assert_eq!(
        decode_response_error(&over),
        MailboxV1Error::TooLarge {
            len: over.len(),
            max: MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES,
        }
    );
    // Padding past the cap is refused alike.
    let mut padded = fetch;
    padded.resize(MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES + 1, 0);
    assert!(matches!(
        decode_response_error(&padded),
        MailboxV1Error::TooLarge {
            max: MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES,
            ..
        }
    ));
}
