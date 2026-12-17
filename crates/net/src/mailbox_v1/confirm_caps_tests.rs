// SPDX-License-Identifier: AGPL-3.0-only
//! The stream caps of the three confirms (ADR 0021 section 2.12, ADR 0025
//! section 2.8.3): a confirm is read for at most its cap plus one byte, from
//! the first byte on, not for the 256 KiB a `Put` needs. Every case counts the
//! bytes the reader took from the stream (`Cursor::position`), because the
//! answer alone is the same with or without the cap. The client codec writes
//! both new confirms and the node codec reads them back.

use libp2p::futures::io::Cursor;
use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::mailbox_id::MailboxId;
use pigeon_proto::mailbox_v1::{
    ConfirmIntro, ConfirmMailbox, IntroBlobName, IntroBlobNames, MailboxBlobDigest,
    MailboxBlobDigests, MailboxV1Error, Request,
    limits::{
        MAX_CONFIRM_INTRO_REQUEST_BYTES, MAX_CONFIRM_LINKING_INTRO_REQUEST_BYTES,
        MAX_CONFIRM_MAILBOX_REQUEST_BYTES, MAX_GET_BLOBS,
    },
};
use request_response::Codec as _;

use super::*;

/// `MailboxRequest.confirm_linking_intro` (field 11, length-delimited).
const CONFIRM_LINKING_TAG: u8 = (11 << 3) | 2;
/// `MailboxRequest.confirm_mailbox` (field 12).
const CONFIRM_MAILBOX_TAG: u8 = (12 << 3) | 2;
/// `MailboxRequest.confirm_intro` (field 13).
const CONFIRM_INTRO_TAG: u8 = (13 << 3) | 2;
/// 300 KiB, above `MAX_REQUEST_BYTES`.
const THREE_HUNDRED_KIB: usize = 300 * 1024;

/// `count` strictly ascending 32-byte values.
fn ascending(count: usize) -> Vec<[u8; 32]> {
    (1..=count)
        .map(|index| {
            let mut value = [0x30_u8; 32];
            value[0] = u8::try_from(index).unwrap();
            value
        })
        .collect()
}

/// The largest legal mailbox confirm: 64 digests, the longest time.
fn confirm_mailbox() -> Request {
    Request::ConfirmMailbox(ConfirmMailbox {
        mailbox_id: MailboxId::new([3; 32]),
        confirm_ts_ms: u64::MAX,
        digests: MailboxBlobDigests::new(
            ascending(MAX_GET_BLOBS)
                .into_iter()
                .map(MailboxBlobDigest::new)
                .collect(),
        )
        .unwrap(),
        signature: [0x17; 64],
    })
}

/// The largest legal intro confirm: 64 names, device 127.
fn confirm_intro() -> Request {
    Request::ConfirmIntro(ConfirmIntro {
        account_id: [0x42; 32],
        device_id: 127,
        names: IntroBlobNames::new(
            ascending(MAX_GET_BLOBS)
                .into_iter()
                .map(IntroBlobName::new)
                .collect(),
        )
        .unwrap(),
        auth_proof: [0x18; 64],
        challenge_nonce: ChallengeNonce::new([0x23; 32]),
    })
}

/// A stream of `total` bytes that starts with `first_byte`.
fn stream_of(first_byte: u8, total: usize) -> Vec<u8> {
    let mut bytes = vec![0_u8; total];
    bytes[0] = first_byte;
    bytes
}

/// `request` encoded and followed by one unknown bytes field (number 15,
/// two-byte length) so that the message is exactly `total` bytes: a valid
/// request that is not canonical.
fn padded_to(request: &Request, total: usize) -> Vec<u8> {
    let mut bytes = request.encode().unwrap();
    let extra = total - bytes.len();
    let content = extra - 3;
    assert!((128..16_384).contains(&content), "a two-byte length");
    bytes.push(0x7A);
    bytes.push(0x80 | u8::try_from(content & 0x7F).unwrap());
    bytes.push(u8::try_from(content >> 7).unwrap());
    bytes.resize(total, 0);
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

/// A stream of 300 KiB behind `tag`: read for `cap + 1` bytes and refused by
/// the cap of its kind.
async fn assert_read_for_cap_plus_one(tag: u8, cap: usize) {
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

#[tokio::test]
async fn a_mailbox_confirm_stream_is_read_for_2961_bytes() {
    assert_eq!(MAX_CONFIRM_MAILBOX_REQUEST_BYTES, 2960);
    assert_read_for_cap_plus_one(CONFIRM_MAILBOX_TAG, 2960).await;
}

#[tokio::test]
async fn an_intro_confirm_stream_is_read_for_3005_bytes() {
    assert_eq!(MAX_CONFIRM_INTRO_REQUEST_BYTES, 3004);
    assert_read_for_cap_plus_one(CONFIRM_INTRO_TAG, 3004).await;
}

#[tokio::test]
async fn a_linking_confirm_stream_is_read_for_2993_bytes() {
    assert_eq!(MAX_CONFIRM_LINKING_INTRO_REQUEST_BYTES, 2992);
    assert_read_for_cap_plus_one(CONFIRM_LINKING_TAG, 2992).await;
}

#[tokio::test]
async fn a_confirm_request_one_byte_over_its_cap_is_refused_at_the_stream() {
    // At the cap the size passes and the canonical check refuses the padding;
    // one byte above, the size does. Neither is a stream error.
    for (request, cap) in [
        (confirm_mailbox(), MAX_CONFIRM_MAILBOX_REQUEST_BYTES),
        (confirm_intro(), MAX_CONFIRM_INTRO_REQUEST_BYTES),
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
async fn a_confirm_request_at_its_exact_size_is_read_whole_and_accepted() {
    for request in [confirm_mailbox(), confirm_intro()] {
        let bytes = request.encode().unwrap();
        let length = bytes.len() as u64;
        let (read, taken) = node_reads(bytes).await;
        assert_eq!(taken, length);
        assert_eq!(
            read.into_result().unwrap().encode().unwrap(),
            request.encode().unwrap()
        );
    }
}

#[tokio::test]
async fn the_client_codec_encodes_both_confirm_kinds_and_the_node_codec_reads_them_back() {
    for request in [confirm_mailbox(), confirm_intro()] {
        let mut written = Cursor::new(Vec::new());
        MailboxV1ClientCodec
            .write_request(
                &protocol(),
                &mut written,
                Request::decode(&request.encode().unwrap()).unwrap().into(),
            )
            .await
            .unwrap();
        let bytes = written.into_inner();
        assert_eq!(bytes, request.encode().unwrap());
        let (read, taken) = node_reads(bytes.clone()).await;
        assert_eq!(taken, bytes.len() as u64);
        assert_eq!(
            read.into_result().unwrap().encode().unwrap(),
            request.encode().unwrap()
        );
    }
}
