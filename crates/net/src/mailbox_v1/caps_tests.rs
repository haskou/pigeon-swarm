// SPDX-License-Identifier: AGPL-3.0-only
//! The per-request stream caps of the linking requests (PS-618, ADR 0025
//! section 2.5, SL-T610 cases B9, C2, C3 and C8).
//!
//! A linking request is an envelope whose first byte is the tag of its body, so
//! the reader knows its cap from one byte and stops there: a publish stream of
//! 300 KiB is read for 1 906 bytes, not for the 256 KiB the `Put` messages
//! need. Every case here counts the bytes the reader took from the stream
//! (`Cursor::position`), because the answer alone (`INVALID`) is the same with
//! or without the cap.

use std::io;

use libp2p::futures::io::Cursor;
use pigeon_proto::mailbox_v1::{
    CloseLinking, FetchLinkingBundle, LinkingBundleBytes, MailboxV1Error, Request, Response,
    limits::{
        ACCOUNT_ID_BYTES, LINKING_BUNDLE_BYTES, MAX_CLOSE_LINKING_REQUEST_BYTES,
        MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES, MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES,
        MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
    },
};
use request_response::Codec as _;

use super::*;

/// `MailboxRequest.publish_linking_bundle` (field 8, length-delimited).
const PUBLISH_TAG: u8 = (8 << 3) | 2;
/// `MailboxRequest.fetch_linking_bundle` (field 9).
const FETCH_TAG: u8 = (9 << 3) | 2;
/// `MailboxRequest.close_linking` (field 10).
const CLOSE_TAG: u8 = (10 << 3) | 2;
/// `MailboxResponse.fetch_linking_bundle` (field 11).
const FETCH_RESPONSE_TAG: u8 = (11 << 3) | 2;
/// 300 KiB, above `MAX_REQUEST_BYTES`.
const THREE_HUNDRED_KIB: usize = 300 * 1024;

fn publish() -> Request {
    Request::PublishLinkingBundle(LinkingBundleBytes::new([0x5A; LINKING_BUNDLE_BYTES]))
}

fn fetch() -> Request {
    Request::FetchLinkingBundle(FetchLinkingBundle {
        account_id: [0x42; ACCOUNT_ID_BYTES],
    })
}

fn close() -> Request {
    Request::CloseLinking(CloseLinking {
        account_id: [0x42; ACCOUNT_ID_BYTES],
        auth_proof: [0x17; 64],
        challenge_nonce: pigeon_proto::challenge::ChallengeNonce::new([0x23; 32]),
    })
}

/// `request` encoded and followed by one unknown field (number 15) so that the
/// message is exactly `total` bytes: a valid request that is not canonical.
fn padded_to(request: &Request, total: usize) -> Vec<u8> {
    let mut bytes = request.encode().unwrap();
    let extra = total
        .checked_sub(bytes.len())
        .expect("the request is longer than the total");
    assert!(
        (2..130).contains(&extra),
        "one unknown field of one length byte"
    );
    bytes.extend_from_slice(&[0x7A, u8::try_from(extra - 2).unwrap()]);
    bytes.resize(total, 0);
    bytes
}

/// A stream of `total` bytes that starts with `first_byte`.
fn stream_of(first_byte: u8, total: usize) -> Vec<u8> {
    let mut bytes = vec![0_u8; total];
    bytes[0] = first_byte;
    bytes
}

/// What the node codec reads from `bytes`, and how many bytes it took.
async fn node_reads(bytes: Vec<u8>) -> (WireRequest, u64) {
    let mut wire = Cursor::new(bytes);
    let read = node_codec()
        .read_request(&protocol(), &mut wire)
        .await
        .unwrap();
    (wire_of(read), wire.position())
}

/// The error a decode failure of the response side carries.
fn wire_error(error: &io::Error) -> &MailboxV1Error {
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<MailboxV1Error>())
        .expect("a MailboxV1Error")
}

#[test]
fn the_tags_are_the_first_bytes_of_the_encoded_messages() {
    // The tag table of `caps` repeats the field numbers of the proto file; if
    // the encoder ever put a linking body behind another byte, or renumbered it,
    // this fails before a cap silently stops applying.
    assert_eq!(
        publish().encode().unwrap()[0],
        caps::PUBLISH_LINKING_BUNDLE_TAG
    );
    assert_eq!(fetch().encode().unwrap()[0], caps::FETCH_LINKING_BUNDLE_TAG);
    assert_eq!(close().encode().unwrap()[0], caps::CLOSE_LINKING_TAG);
    let response = Response::FetchLinkingBundle {
        bundle: LinkingBundleBytes::new([0x5A; LINKING_BUNDLE_BYTES]),
    };
    assert_eq!(
        response.encode().unwrap()[0],
        caps::FETCH_LINKING_BUNDLE_RESPONSE_TAG
    );
}

#[tokio::test]
async fn a_publish_stream_of_three_hundred_kib_is_read_for_one_thousand_nine_hundred_six_bytes() {
    // B9: with the publish tag first the cap is 1 905, so 1 906 bytes are taken.
    let (read, taken) = node_reads(stream_of(PUBLISH_TAG, THREE_HUNDRED_KIB)).await;
    assert_eq!(taken, MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES as u64 + 1);
    assert_eq!(taken, 1906);
    assert!(
        matches!(
            read,
            WireRequest::Refused(MailboxV1Error::TooLarge { max: 1905, .. })
        ),
        "{read:?}"
    );
}

#[tokio::test]
async fn a_fetch_stream_is_read_for_fifty_seven_bytes_and_a_close_stream_for_one_seventy_seven() {
    // B9: the caps of the other two linking requests, 56 and 176.
    for (tag, cap) in [
        (FETCH_TAG, MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES),
        (CLOSE_TAG, MAX_CLOSE_LINKING_REQUEST_BYTES),
    ] {
        let (read, taken) = node_reads(stream_of(tag, THREE_HUNDRED_KIB)).await;
        assert_eq!(taken, cap as u64 + 1, "tag {tag:#04x}");
        assert!(
            matches!(
                read,
                WireRequest::Refused(MailboxV1Error::TooLarge { max, .. }) if max == cap
            ),
            "{read:?}"
        );
    }
    assert_eq!(MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES, 56);
    assert_eq!(MAX_CLOSE_LINKING_REQUEST_BYTES, 176);
}

#[tokio::test]
async fn a_linking_request_one_byte_over_its_cap_is_refused_by_size_and_at_the_cap_by_form() {
    // B9: 1 905 / 1 906, 56 / 57 and 176 / 177 bytes, each padded with an unknown
    // field. At the cap the size passes and the canonical check refuses it; one
    // above, the size does. Neither is a stream error.
    for (request, cap) in [
        (publish(), MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES),
        (fetch(), MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES),
        (close(), MAX_CLOSE_LINKING_REQUEST_BYTES),
    ] {
        let (at_cap, taken) = node_reads(padded_to(&request, cap)).await;
        assert_eq!(taken, cap as u64, "{request:?}");
        assert_eq!(
            at_cap,
            WireRequest::Refused(MailboxV1Error::NotCanonical),
            "{request:?}"
        );
        let (over, taken) = node_reads(padded_to(&request, cap + 1)).await;
        assert_eq!(taken, cap as u64 + 1, "{request:?}");
        assert!(
            matches!(
                over,
                WireRequest::Refused(MailboxV1Error::TooLarge { max, .. }) if max == cap
            ),
            "{request:?}: {over:?}"
        );
    }
}

#[tokio::test]
async fn a_linking_request_at_its_exact_size_is_read_whole_and_accepted() {
    // Control for B9: the canonical request is read in full and decodes.
    for request in [publish(), fetch(), close()] {
        let bytes = request.encode().unwrap();
        let length = bytes.len() as u64;
        let (read, taken) = node_reads(bytes).await;
        assert_eq!(taken, length);
        assert_eq!(read, WireRequest::Request(request));
    }
}

#[tokio::test]
async fn every_other_first_byte_keeps_the_overall_request_cap() {
    // B9: the tight caps of the table (linking requests and confirms) do not
    // leak to any other first byte; the request cap stays the largest kind.
    let tight: Vec<u8> = caps::TIGHT_REQUEST_CAPS
        .iter()
        .map(|(tag, _)| *tag)
        .collect();
    assert_eq!(tight, [PUBLISH_TAG, FETCH_TAG, CLOSE_TAG, 0x5a, 0x62, 0x6a]);
    for first_byte in 0..=u8::MAX {
        if tight.contains(&first_byte) {
            continue;
        }
        let (read, taken) = node_reads(stream_of(first_byte, MAX_REQUEST_BYTES * 2)).await;
        assert_eq!(
            taken,
            MAX_REQUEST_BYTES as u64 + 1,
            "first {first_byte:#04x}"
        );
        assert!(matches!(read, WireRequest::Refused(_)), "{read:?}");
    }
}

#[tokio::test]
async fn a_put_at_the_overall_cap_is_still_read_whole() {
    // B9: a `Put` is the message that sets MAX_REQUEST_BYTES; its first byte
    // (field 1) is not a linking tag, so the largest legal one is not cut short.
    let request = Request::Put(pigeon_proto::mailbox_v1::Put {
        mailbox_id: pigeon_proto::mailbox_id::MailboxId::new([3; 32]),
        blob: vec![0xA5; pigeon_proto::mailbox_v1::limits::MAX_BLOB_BYTES],
        replica: false,
        proof: pigeon_proto::mailbox_v1::WriteProof {
            timestamp_ms: 1_700_000_000_000,
            signature: [9; 64],
        },
    });
    let bytes = request.encode().unwrap();
    assert!(bytes.len() > MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES * 100);
    let length = bytes.len() as u64;
    let (read, taken) = node_reads(bytes).await;
    assert_eq!(taken, length);
    assert_eq!(read, WireRequest::Request(request));
}

#[tokio::test]
async fn an_unknown_field_before_a_publish_body_falls_back_to_the_overall_cap() {
    // C3: the first byte is not a linking tag, so the reader takes the overall
    // cap; the whole message is read (it is shorter) and the decoder refuses
    // it from its first byte, a field before the body, before protobuf reads
    // it (SL-PS827 item 1), as `Refused`, never as a stream error.
    let publish_bytes = publish().encode().unwrap();
    let unknown_field = |length: usize| {
        let mut field = vec![0x7A, 0x80 | u8::try_from(length & 0x7F).unwrap()];
        field.push(u8::try_from(length >> 7).unwrap());
        field.resize(3 + length, 0);
        field
    };

    // Small: the request fits its cap, so only the canonical check refuses it.
    let mut small = vec![0x7A, 0x04, 1, 2, 3, 4];
    small.extend_from_slice(&publish_bytes);
    assert!(small.len() <= MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES);
    let total = small.len() as u64;
    let (read, taken) = node_reads(small).await;
    assert_eq!(taken, total);
    assert_eq!(read, WireRequest::Refused(MailboxV1Error::NotCanonical));

    // Large: below the overall cap, above the cap of a publish.
    let mut large = unknown_field(5000);
    large.extend_from_slice(&publish_bytes);
    assert!(large.len() < MAX_REQUEST_BYTES);
    let total = large.len() as u64;
    let (read, taken) = node_reads(large).await;
    assert_eq!(taken, total, "the reader did not stop at the overall cap");
    assert_eq!(read, WireRequest::Refused(MailboxV1Error::NotCanonical));
}

#[tokio::test]
async fn a_publish_cut_short_mid_request_is_refused_as_malformed() {
    // C2: the bundle length prefix says 1 881 bytes, 1 000 are there and the
    // stream ends. `Refused`, with exactly those bytes read.
    let whole = publish().encode().unwrap();
    for present in [1_usize, 5, 1000] {
        let cut = whole[..present].to_vec();
        let (read, taken) = node_reads(cut).await;
        assert_eq!(taken, present as u64);
        assert!(matches!(read, WireRequest::Refused(_)), "{read:?}");
    }
    let (read, _) = node_reads(whole[..1000].to_vec()).await;
    assert_eq!(read, WireRequest::Refused(MailboxV1Error::Malformed));
    // An empty stream is a refused request too, not a hang or a panic.
    let (read, taken) = node_reads(Vec::new()).await;
    assert_eq!(taken, 0);
    assert!(matches!(read, WireRequest::Refused(_)), "{read:?}");
}

#[tokio::test]
async fn the_client_codec_reads_a_linking_request_with_the_same_caps() {
    // The shared reader: a request stream the client is sent is cut at the cap
    // of its tag and stays an error of that stream.
    let mut wire = Cursor::new(stream_of(PUBLISH_TAG, THREE_HUNDRED_KIB));
    let error = MailboxV1ClientCodec
        .read_request(&protocol(), &mut wire)
        .await
        .unwrap_err();
    assert!(matches!(
        wire_error(&error),
        MailboxV1Error::TooLarge { max: 1905, .. }
    ));
    assert_eq!(wire.position(), 1906);
}

#[tokio::test]
async fn a_fetch_response_of_one_thousand_nine_hundred_six_bytes_is_refused_by_the_response_cap() {
    // C8: the client reads a fetch response (envelope field 11) for at most
    // 1 906 bytes of a 300 KiB stream and refuses it by the cap of 1 905.
    for codec_is_client in [true, false] {
        let mut wire = Cursor::new(stream_of(FETCH_RESPONSE_TAG, THREE_HUNDRED_KIB));
        let error = if codec_is_client {
            MailboxV1ClientCodec
                .read_response(&protocol(), &mut wire)
                .await
        } else {
            node_codec()
                .read_response(&protocol(), &mut wire)
                .await
                .map(Answer::into_response)
        }
        .unwrap_err();
        assert!(
            matches!(
                wire_error(&error),
                MailboxV1Error::TooLarge { max: 1905, .. }
            ),
            "{error:?}"
        );
        assert_eq!(
            wire.position(),
            MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES as u64 + 1
        );
    }
}

#[tokio::test]
async fn a_fetch_response_at_its_cap_is_read_whole_and_one_over_is_refused() {
    // C8: 1 905 and 1 906 bytes. The real response is 1 887 bytes; padded to the
    // cap it is read in full and refused as not canonical, one more is too large.
    let response = Response::FetchLinkingBundle {
        bundle: LinkingBundleBytes::new([0x5A; LINKING_BUNDLE_BYTES]),
    };
    // Padded with field 16 (a two-byte tag), unknown to the response envelope:
    // field 15 is the intro confirm response (ADR 0021 section 2.12).
    let mut at_cap = response.encode().unwrap();
    at_cap.extend_from_slice(&[0x82, 0x01, 15]);
    at_cap.resize(MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES, 0);
    let mut wire = Cursor::new(at_cap);
    let error = MailboxV1ClientCodec
        .read_response(&protocol(), &mut wire)
        .await
        .unwrap_err();
    assert_eq!(wire_error(&error), &MailboxV1Error::NotCanonical);
    assert_eq!(wire.position(), 1905);

    // Control: the canonical response is read in full and decodes.
    let bytes = response.encode().unwrap();
    let mut wire = Cursor::new(bytes);
    let read = MailboxV1ClientCodec
        .read_response(&protocol(), &mut wire)
        .await
        .unwrap();
    assert_eq!(read, response);
}

#[tokio::test]
async fn every_other_response_first_byte_keeps_the_overall_response_cap() {
    for first_byte in 0..=u8::MAX {
        if first_byte == FETCH_RESPONSE_TAG {
            continue;
        }
        let mut wire = Cursor::new(stream_of(first_byte, MAX_RESPONSE_BYTES * 2));
        let error = MailboxV1ClientCodec
            .read_response(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            wire.position(),
            MAX_RESPONSE_BYTES as u64 + 1,
            "first {first_byte:#04x}"
        );
    }
}
