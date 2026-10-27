// SPDX-License-Identifier: AGPL-3.0-only
//! The stream caps of the linking requests against a real node (PS-618, ADR
//! 0025 section 2.5, SL-T610 cases B9, C2 and C3).
//!
//! The reader of `pigeon-net` takes the cap of a request from its first byte, so
//! a publish stream of 300 KiB is read for 1 906 bytes and not 256 KiB. How many
//! bytes it takes is proved byte by byte in `pigeon-net`
//! (`mailbox_v1::caps_tests`); here the requests go through TCP, Noise and
//! Yamux into the real codec and service, and what must hold at the node is the
//! answer and the state. Each refused request is `INVALID`, or the stream fails
//! because the node stopped reading while the client was still writing; in both
//! cases no bundle is bound, no queue opens and nothing is stored. The bundle
//! inside is a real one (`TemporaryIdentity`, `sign_linking_bundle`): the same
//! bytes in a well-formed request are accepted, so only the form of the stream
//! can be the reason for the refusal.
//!
//! The client side of the same rule (a fetch response of 1 906 bytes is refused
//! by the response cap, C8) is in `pigeon-net` too: the node never reads
//! responses.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{
    intro_node::{IntroNode, ServedIntro, denied},
    linking::{
        IDENTITY_AT, Invitation, NON_CANONICAL_POINT, assert_nothing_bound, field, raw_close,
        raw_fetch, raw_publish, with_curve_point,
    },
    raw_v1::RawClient,
};
use libp2p::PeerId;
use pigeon_proto::mailbox_v1::{
    ErrorCode, Response,
    limits::{
        ACCOUNT_ID_BYTES, MAX_CLOSE_LINKING_REQUEST_BYTES, MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES,
        MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES, MAX_REQUEST_BYTES,
    },
};

/// 300 KiB, above `MAX_REQUEST_BYTES`.
const THREE_HUNDRED_KIB: usize = 300 * 1024;

/// A running node, a client connected to it and a real invitation.
struct Wire {
    client: RawClient,
    node_peer: PeerId,
    served: ServedIntro,
    invitation: Invitation,
}

impl Wire {
    async fn start() -> Self {
        let node = IntroNode::new(&[]);
        let invitation = Invitation::now(&node);
        let served = node.serve().await;
        let mut client = RawClient::new();
        let node_peer = client.connect(&served.addr).await;
        Self {
            client,
            node_peer,
            served,
            invitation,
        }
    }

    /// Sends `bytes`; `None` when the stream failed instead of being answered.
    async fn try_send(&mut self, bytes: Vec<u8>) -> Option<Response> {
        self.client.request(self.node_peer, bytes).await.ok()
    }

    /// The request is refused: `INVALID`, or a failed stream. Never an answer
    /// that serves it.
    async fn expect_refused(&mut self, bytes: Vec<u8>, what: &str) {
        match self.try_send(bytes).await {
            None | Some(Response::Error(ErrorCode::Invalid)) => {}
            Some(other) => panic!("{what}: {other:?}"),
        }
    }

    /// After a refusal: nothing is bound and nothing is stored.
    fn assert_no_state(&self) {
        assert_nothing_bound(&self.served.node, &self.invitation);
    }

    /// Control: the real bundle in a well-formed request is accepted, so the
    /// refusals above were about the stream and not the bundle.
    async fn assert_the_bundle_itself_is_accepted(&mut self) {
        let bytes = raw_publish(self.invitation.bytes());
        assert_eq!(
            self.try_send(bytes).await,
            Some(Response::PublishLinkingBundle)
        );
    }
}

/// `request` followed by one unknown field (number 15) so that the message is
/// exactly `total` bytes.
fn padded_to(mut request: Vec<u8>, total: usize) -> Vec<u8> {
    let extra = total - request.len();
    assert!(
        (2..130).contains(&extra),
        "one unknown field, one length byte"
    );
    request.extend_from_slice(&[0x7A, u8::try_from(extra - 2).unwrap()]);
    request.resize(total, 0);
    request
}

#[tokio::test(flavor = "multi_thread")]
async fn a_publish_with_its_bundle_followed_by_three_hundred_kib_is_refused_and_binds_nothing() {
    // B9: the publish tag first, then the real bundle, then padding to 300 KiB.
    // The reader takes 1 906 bytes; the request is cut inside the padding and
    // refused. The same bytes without the padding are a publish.
    let mut wire = Wire::start().await;
    let mut stream = raw_publish(wire.invitation.bytes());
    stream.resize(THREE_HUNDRED_KIB, 0);
    wire.expect_refused(stream, "publish + 300 KiB").await;
    wire.assert_no_state();
    wire.assert_the_bundle_itself_is_accepted().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_publish_of_one_thousand_nine_hundred_five_and_six_bytes_is_refused_and_binds_nothing() {
    // B9: 1 905 (at the cap: refused as not canonical) and 1 906 (over it).
    let mut wire = Wire::start().await;
    let exact = raw_publish(wire.invitation.bytes());
    for total in [
        MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES,
        MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES + 1,
    ] {
        wire.expect_refused(padded_to(exact.clone(), total), &format!("{total} bytes"))
            .await;
        wire.assert_no_state();
    }
    wire.assert_the_bundle_itself_is_accepted().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fetch_of_fifty_six_and_fifty_seven_bytes_is_refused_and_serves_nothing() {
    // B9: the node holds a live bundle, so a fetch that was read whole would be
    // served (as the control shows); the padded ones are refused, not served.
    let mut wire = Wire::start().await;
    wire.assert_the_bundle_itself_is_accepted().await;
    let account_id = wire.invitation.account_id();
    let exact = raw_fetch(&account_id);
    for total in [
        MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES,
        MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES + 1,
    ] {
        wire.expect_refused(padded_to(exact.clone(), total), &format!("{total} bytes"))
            .await;
    }
    assert!(matches!(
        wire.try_send(exact).await,
        Some(Response::FetchLinkingBundle { .. })
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_close_of_one_seventy_six_and_seventy_seven_bytes_is_refused_and_closes_nothing() {
    // B9: padded closes are refused whatever their proof says, and the live
    // bundle stays served.
    let mut wire = Wire::start().await;
    wire.assert_the_bundle_itself_is_accepted().await;
    let account_id = wire.invitation.account_id();
    let exact = raw_close(&account_id, &[0x17; 64], &[0x23; 32]);
    for total in [
        MAX_CLOSE_LINKING_REQUEST_BYTES,
        MAX_CLOSE_LINKING_REQUEST_BYTES + 1,
    ] {
        wire.expect_refused(padded_to(exact.clone(), total), &format!("{total} bytes"))
            .await;
    }
    assert!(matches!(
        wire.try_send(raw_fetch(&account_id)).await,
        Some(Response::FetchLinkingBundle { .. })
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fetch_or_close_stream_of_three_hundred_kib_is_refused() {
    // B9: the other two tags cut a 300 KiB stream as well.
    let mut wire = Wire::start().await;
    let account_id = wire.invitation.account_id();
    for mut stream in [
        raw_fetch(&account_id),
        raw_close(&account_id, &[0x17; 64], &[0x23; 32]),
    ] {
        stream.resize(THREE_HUNDRED_KIB, 0);
        wire.expect_refused(stream, "300 KiB").await;
    }
    wire.assert_no_state();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_publish_cut_short_in_the_middle_of_its_bundle_is_refused_and_binds_nothing() {
    // C2: the length prefix says 1 881 bytes, 1 000 are sent and the stream ends.
    let mut wire = Wire::start().await;
    let whole = raw_publish(wire.invitation.bytes());
    wire.expect_refused(whole[..1000].to_vec(), "cut at 1 000 bytes")
        .await;
    wire.assert_no_state();
    wire.assert_the_bundle_itself_is_accepted().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_field_before_a_real_publish_is_refused_and_binds_nothing() {
    // C3: the first byte is not a linking tag, so the reader falls back to the
    // overall cap; the per-variant cap and the canonical check refuse it. The
    // bundle is real: without the unknown field it is accepted.
    let mut wire = Wire::start().await;
    let publish = raw_publish(wire.invitation.bytes());

    let mut small = field(15, &[1, 2, 3, 4]);
    small.extend_from_slice(&publish);
    wire.expect_refused(small, "small unknown field first")
        .await;

    // Above the cap of a publish, below the overall cap.
    let mut large = field(15, &[0; 5000]);
    large.extend_from_slice(&publish);
    assert!(large.len() < MAX_REQUEST_BYTES);
    wire.expect_refused(large, "5 000-byte unknown field first")
        .await;

    // Above the overall cap: cut at MAX_REQUEST_BYTES + 1.
    let mut huge = field(15, &vec![0; THREE_HUNDRED_KIB]);
    huge.extend_from_slice(&publish);
    wire.expect_refused(huge, "300 KiB unknown field first")
        .await;

    wire.assert_no_state();
    wire.assert_the_bundle_itself_is_accepted().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_publish_stream_leaves_the_connection_able_to_ask_again() {
    // The refusal is an answer on one stream, not a reason to drop the peer:
    // the same connection serves the next request.
    let mut wire = Wire::start().await;
    let mut stream = raw_publish(wire.invitation.bytes());
    stream.resize(THREE_HUNDRED_KIB, 0);
    wire.expect_refused(stream, "300 KiB").await;
    assert_eq!(
        wire.try_send(raw_fetch(&[0x42; ACCOUNT_ID_BYTES])).await,
        Some(denied())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn publishes_refused_by_size_spend_no_publish_token() {
    // PS-616 (SL-R618 review): step 1 of ADR 0025 section 2.6.1 comes before the
    // rate of step 6, so a refusal by size costs the sender no token. Eight
    // over-cap publishes, more than the burst of five, leave all five tokens:
    // five publishes that reach step 7 are `INVALID` and the sixth is
    // `QUOTA_EXCEEDED`.
    let mut wire = Wire::start().await;
    for _ in 0..8 {
        let mut stream = raw_publish(wire.invitation.bytes());
        stream.resize(THREE_HUNDRED_KIB, 0);
        wire.expect_refused(stream, "publish + 300 KiB").await;
    }
    let non_canonical = with_curve_point(wire.invitation.bytes(), IDENTITY_AT, NON_CANONICAL_POINT);
    for token in 1..=5 {
        assert_eq!(
            wire.try_send(raw_publish(&non_canonical)).await,
            Some(Response::Error(ErrorCode::Invalid)),
            "token {token}"
        );
    }
    assert_eq!(
        wire.try_send(raw_publish(&non_canonical)).await,
        Some(Response::Error(ErrorCode::QuotaExceeded))
    );
}
