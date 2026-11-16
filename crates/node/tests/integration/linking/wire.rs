// SPDX-License-Identifier: AGPL-3.0-only
//! The linking requests as bytes on `/pigeon/mailbox/1`: the exact field lengths, malformed
//! requests and the stream caps, against a real node over TCP, Noise and Yamux.
//!
//! Sections, in order: `wire`, `caps` (former files `tests/integration/linking_*.rs`).

use crate::common;

use common::{
    intro_node::{IntroNode, ServedIntro, denied},
    linking::{
        IDENTITY_AT, Invitation, NON_CANONICAL_POINT, assert_nothing_bound, field, raw_challenge,
        raw_close, raw_fetch, raw_publish, with_curve_point,
    },
    raw_v1::RawClient,
};
use libp2p::PeerId;
use pigeon_proto::mailbox_v1::{
    ErrorCode, Response,
    limits::{
        ACCOUNT_ID_BYTES, LINKING_BUNDLE_BYTES, MAX_CLOSE_LINKING_REQUEST_BYTES,
        MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES, MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES,
        MAX_REQUEST_BYTES,
    },
};
use std::time::Duration;

/// How long a refused stream may stay unanswered before the test counts it as
/// failed. The node answers `INVALID` for most refused requests at once, so the
/// window is not about those. Only the 300 KiB streams look unanswered, because
/// the client blocks on flow control while still writing and reads the answer
/// only afterwards; such a stream ends only when the raw client gives up, on
/// its own request timeout (the libp2p default of 10 s, `common/raw_v1.rs`),
/// and waiting it out cost 80 s in this file (PS-648 measurement). A request
/// that the node serves is answered in milliseconds, so two seconds still tell
/// a refusal from an answer. The trade-off: an answer that arrives later than
/// the window is not inspected, so a node that served an oversize request
/// slowly would count as refused. The production node timeout is covered by
/// the config tests in `crates/node/src/config.rs`.
const REFUSAL_WINDOW: Duration = Duration::from_secs(2);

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

    /// Sends `bytes` and takes the answer; the stream must not fail.
    async fn send(&mut self, bytes: Vec<u8>) -> Response {
        self.client.request(self.node_peer, bytes).await.unwrap()
    }

    /// The request is answered `INVALID`.
    async fn expect_invalid(&mut self, bytes: Vec<u8>, what: &str) {
        assert_eq!(
            self.send(bytes).await,
            Response::Error(ErrorCode::Invalid),
            "{what}"
        );
    }

    /// Sends `bytes`; `None` when the stream failed instead of being answered.
    async fn try_send(&mut self, bytes: Vec<u8>) -> Option<Response> {
        self.client.request(self.node_peer, bytes).await.ok()
    }

    /// The request is refused: `INVALID`, or a stream that fails or stays
    /// unanswered for `REFUSAL_WINDOW`. Never an answer that serves it.
    async fn expect_refused(&mut self, bytes: Vec<u8>, what: &str) {
        match tokio::time::timeout(REFUSAL_WINDOW, self.try_send(bytes)).await {
            Err(_) | Ok(None | Some(Response::Error(ErrorCode::Invalid))) => {}
            Ok(Some(other)) => panic!("{what}: {other:?}"),
        }
    }

    /// The request is served: the node answers within `REFUSAL_WINDOW`. A
    /// control that times out fails the test; it is not a refusal.
    async fn expect_answered(&mut self, bytes: Vec<u8>, what: &str) -> Response {
        match tokio::time::timeout(REFUSAL_WINDOW, self.client.request(self.node_peer, bytes)).await
        {
            Ok(Ok(response)) => response,
            Ok(Err(_)) => panic!("{what}: the stream failed instead of being answered"),
            Err(elapsed) => panic!("{what}: no answer within {REFUSAL_WINDOW:?} ({elapsed})"),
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
            self.expect_answered(bytes, "the bundle itself").await,
            Response::PublishLinkingBundle
        );
    }
}

// ----------------------------------------------------------------------
// Section `wire`
//
// The linking requests as bytes on `/pigeon/mailbox/1`, tests first (PS-610,
// ADR 0025 §2.5, §2.6.1 steps 1 and 2, §2.6.4, §2.6.5): sizes one below, at
// and one above the exact field lengths, fields in the wrong places and a
// challenge purpose the node does not know.
//
// A typed client cannot build these requests, so they are written as bytes to
// a real node over TCP, Noise and Yamux; the node answers with its own codec.
// Every malformed request is `INVALID` and leaves no state. The cap on how
// much of a stream the reader takes before it decodes is PS-618, not here.
// ----------------------------------------------------------------------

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
    let mut wire = Wire::start().await;
    let exact = wire.invitation.bytes().to_vec();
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
    let mut wire = Wire::start().await;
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
    let mut wire = Wire::start().await;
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
    let mut wire = Wire::start().await;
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
    let mut wire = Wire::start().await;
    let bundle = &wire.invitation.bytes().to_vec();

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
    let mut wire = Wire::start().await;
    wire.expect_invalid(raw_challenge(5, &[0x42; 32]), "purpose 5")
        .await;
    let _ = &wire.served;
}

// ----------------------------------------------------------------------
// Section `caps`
//
// The stream caps of the linking requests against a real node (PS-618, ADR
// 0025 section 2.5, SL-T610 cases B9, C2 and C3).
//
// The reader of `pigeon-net` takes the cap of a request from its first byte, so
// a publish stream of 300 KiB is read for 1 906 bytes and not 256 KiB. How many
// bytes it takes is proved byte by byte in `pigeon-net`
// (`mailbox_v1::caps_tests`); here the requests go through TCP, Noise and
// Yamux into the real codec and service, and what must hold at the node is the
// answer and the state. Each refused request is `INVALID`, or the stream fails
// because the node stopped reading while the client was still writing; in both
// cases no bundle is bound, no queue opens and nothing is stored. The bundle
// inside is a real one (`TemporaryIdentity`, `sign_linking_bundle`): the same
// bytes in a well-formed request are accepted, so only the form of the stream
// can be the reason for the refusal.
//
// The client side of the same rule (a fetch response of 1 906 bytes is refused
// by the response cap, C8) is in `pigeon-net` too: the node never reads
// responses.
// ----------------------------------------------------------------------

/// 300 KiB, above `MAX_REQUEST_BYTES`.
const THREE_HUNDRED_KIB: usize = 300 * 1024;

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
    let account_id = wire.invitation.temporary_id();
    let exact = raw_fetch(&account_id);
    for total in [
        MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES,
        MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES + 1,
    ] {
        wire.expect_refused(padded_to(exact.clone(), total), &format!("{total} bytes"))
            .await;
    }
    assert!(matches!(
        wire.expect_answered(exact, "the live fetch").await,
        Response::FetchLinkingBundle { .. }
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_close_of_one_seventy_six_and_seventy_seven_bytes_is_refused_and_closes_nothing() {
    // B9: padded closes are refused whatever their proof says, and the live
    // bundle stays served.
    let mut wire = Wire::start().await;
    wire.assert_the_bundle_itself_is_accepted().await;
    let account_id = wire.invitation.temporary_id();
    let exact = raw_close(&account_id, &[0x17; 64], &[0x23; 32]);
    for total in [
        MAX_CLOSE_LINKING_REQUEST_BYTES,
        MAX_CLOSE_LINKING_REQUEST_BYTES + 1,
    ] {
        wire.expect_refused(padded_to(exact.clone(), total), &format!("{total} bytes"))
            .await;
    }
    assert!(matches!(
        wire.expect_answered(raw_fetch(&account_id), "the live fetch")
            .await,
        Response::FetchLinkingBundle { .. }
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fetch_or_close_stream_of_three_hundred_kib_is_refused() {
    // B9: the other two tags cut a 300 KiB stream as well.
    let mut wire = Wire::start().await;
    let account_id = wire.invitation.temporary_id();
    for mut stream in [
        raw_fetch(&account_id),
        raw_close(&account_id, &[0x17; 64], &[0x23; 32]),
    ] {
        stream.resize(THREE_HUNDRED_KIB, 0);
        wire.expect_refused(stream, "300 KiB").await;
    }
    wire.assert_no_state();
    // Control: a well-formed request is answered, so the 300 KiB streams were
    // refused for their form.
    wire.assert_the_bundle_itself_is_accepted().await;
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
        wire.expect_answered(
            raw_fetch(&[0x42; ACCOUNT_ID_BYTES]),
            "the next request on the connection",
        )
        .await,
        denied()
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
            wire.expect_answered(raw_publish(&non_canonical), &format!("token {token}"))
                .await,
            Response::Error(ErrorCode::Invalid),
            "token {token}"
        );
    }
    assert_eq!(
        wire.expect_answered(raw_publish(&non_canonical), "the sixth publish")
            .await,
        Response::Error(ErrorCode::QuotaExceeded)
    );
}
