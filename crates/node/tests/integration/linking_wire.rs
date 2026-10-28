// SPDX-License-Identifier: AGPL-3.0-only
//! The linking requests as bytes on `/pigeon/mailbox/1`, tests first (PS-610,
//! ADR 0025 §2.5, §2.6.1 steps 1 and 2, §2.6.4, §2.6.5): sizes one below, at
//! and one above the exact field lengths, fields in the wrong places and a
//! challenge purpose the node does not know.
//!
//! A typed client cannot build these requests, so they are written as bytes to
//! a real node over TCP, Noise and Yamux; the node answers with its own codec.
//! Every malformed request is `INVALID` and leaves no state. The cap on how
//! much of a stream the reader takes before it decodes is PS-618, not here.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use common::{
    intro_node::{IntroNode, denied},
    linking::{Invitation, field, raw_challenge, raw_close, raw_fetch, raw_publish},
    raw_v1::RawClient,
};
use libp2p::PeerId;
use pigeon_proto::mailbox_v1::{
    ErrorCode, Response,
    limits::{ACCOUNT_ID_BYTES, LINKING_BUNDLE_BYTES},
};

/// A running node and a client connected to it.
struct Wire {
    client: RawClient,
    node_peer: PeerId,
    served: common::intro_node::ServedIntro,
}

impl Wire {
    async fn start() -> (Self, Invitation) {
        let node = IntroNode::new(&[]);
        let invitation = Invitation::now(&node);
        let served = node.serve().await;
        let mut client = RawClient::new();
        let node_peer = client.connect(&served.addr).await;
        (
            Self {
                client,
                node_peer,
                served,
            },
            invitation,
        )
    }

    async fn send(&mut self, bytes: Vec<u8>) -> Response {
        self.client.request(self.node_peer, bytes).await.unwrap()
    }

    async fn expect_invalid(&mut self, bytes: Vec<u8>, what: &str) {
        assert_eq!(
            self.send(bytes).await,
            Response::Error(ErrorCode::Invalid),
            "{what}"
        );
    }
}

/// `bytes` shortened or lengthened by one byte.
fn one_off(bytes: &[u8]) -> [Vec<u8>; 2] {
    let mut shorter = bytes.to_vec();
    shorter.pop();
    let mut longer = bytes.to_vec();
    longer.push(0);
    [shorter, longer]
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bundle_shorter_or_longer_than_one_thousand_eight_hundred_eighty_one_bytes_is_invalid() {
    // B11 (ADR 0025 §2.6.1 steps 1 and 2): the typed request cannot carry
    // another length, so the size cases go over the wire.
    let (mut wire, invitation) = Wire::start().await;
    let exact = invitation.bytes().to_vec();
    for (bytes, length) in one_off(&exact)
        .into_iter()
        .zip([LINKING_BUNDLE_BYTES - 1, LINKING_BUNDLE_BYTES + 1])
    {
        wire.expect_invalid(raw_publish(&bytes), &format!("{length} bytes"))
            .await;
    }
    // Control: exactly 1 881 bytes is a publish.
    assert_eq!(
        wire.send(raw_publish(&exact)).await,
        Response::PublishLinkingBundle
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fetch_close_or_challenge_field_of_another_length_is_invalid() {
    // B11, C7 (§2.6.4, §2.6.5): account and nonce 32 bytes, proof 64 bytes, the
    // challenge subject 32 bytes; one below and one above are INVALID.
    let (mut wire, _) = Wire::start().await;
    let account = [0x42; ACCOUNT_ID_BYTES];
    let proof = [0x17; 64];
    let nonce = [0x23; 32];

    for bytes in one_off(&account) {
        wire.expect_invalid(raw_fetch(&bytes), "fetch account")
            .await;
        wire.expect_invalid(raw_close(&bytes, &proof, &nonce), "close account")
            .await;
        wire.expect_invalid(raw_challenge(4, &bytes), "close challenge subject")
            .await;
    }
    for bytes in one_off(&nonce) {
        wire.expect_invalid(raw_close(&account, &proof, &bytes), "close nonce")
            .await;
    }
    for bytes in one_off(&proof) {
        wire.expect_invalid(raw_close(&account, &bytes, &nonce), "close proof")
            .await;
    }
    // Controls: the exact lengths are well formed, and the node answers them
    // as it answers an unknown account.
    assert_eq!(wire.send(raw_fetch(&account)).await, denied());
    assert_eq!(
        wire.send(raw_close(&account, &proof, &nonce)).await,
        denied()
    );
    assert!(matches!(
        wire.send(raw_challenge(4, &account)).await,
        Response::Challenge { .. }
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_publish_without_a_bundle_is_invalid() {
    // C1: an empty bundle field, and a publish body with no field at all.
    let (mut wire, _) = Wire::start().await;
    wire.expect_invalid(raw_publish(&[]), "empty bundle field")
        .await;
    wire.expect_invalid(field(8, &[]), "publish body without a bundle field")
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_request_bodies_in_one_message_are_invalid() {
    // C4: the protobuf `oneof` keeps the last body it reads, so a close followed
    // by a fetch decodes as a fetch; the re-encoding differs from the input and
    // the request is refused as not canonical (ADR 0012 V10).
    let (mut wire, _) = Wire::start().await;
    let account = [0x42; ACCOUNT_ID_BYTES];
    let mut bytes = raw_close(&account, &[0x17; 64], &[0x23; 32]);
    bytes.extend(raw_fetch(&account));
    wire.expect_invalid(bytes, "close then fetch").await;
    let mut bytes = raw_fetch(&account);
    bytes.extend(raw_close(&account, &[0x17; 64], &[0x23; 32]));
    wire.expect_invalid(bytes, "fetch then close").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_repeated_bundle_field_or_a_non_minimal_length_is_invalid() {
    // C5: the same field twice (the last wins in protobuf) and a length varint
    // padded with a continuation byte decode to a valid request and re-encode
    // differently, so they are refused as not canonical.
    let (mut wire, invitation) = Wire::start().await;
    let bundle = invitation.bytes();

    let mut twice = field(1, bundle);
    twice.extend(field(1, bundle));
    wire.expect_invalid(field(8, &twice), "bundle field twice")
        .await;

    // 1 881 = 0x759: minimal varint D9 0E; padded varint D9 8E 00.
    let mut padded = vec![0x0A, 0xD9, 0x8E, 0x00];
    padded.extend_from_slice(bundle);
    wire.expect_invalid(field(8, &padded), "non-minimal length varint")
        .await;

    // Control: the canonical request is accepted.
    assert_eq!(
        wire.send(raw_publish(bundle)).await,
        Response::PublishLinkingBundle
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_challenge_purpose_the_node_does_not_know_is_invalid() {
    // C7: purposes 0 to 4 are defined (0 and 3 are refused for other reasons);
    // 5 is not defined in this version.
    let (mut wire, _) = Wire::start().await;
    wire.expect_invalid(raw_challenge(5, &[0x42; 32]), "purpose 5")
        .await;
    let _ = &wire.served;
}
