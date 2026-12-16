// SPDX-License-Identifier: AGPL-3.0-only
//! The connection and request limits on a real in-process node over loopback
//! TCP (spec §4.5): a connection over its request rate is not served,
//! another connection is unaffected, and a source prefix over its share of
//! connections is refused while an established member keeps being served.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use common::{
    TestClient, is_probe_answer, probe_request,
    served::{Served, serve_v1_as},
};
use libp2p::PeerId;
use pigeon_node::identity::NodeKeypair;
use pigeon_node::{mailbox_v1::replay::MemoryConfirmState, node::NodeEvent};
use tokio::sync::mpsc;

/// A freed connection slot is polled for up to `SLOT_ATTEMPTS x SLOT_POLL`
/// (30 s): a hang guard only, the wait ends the moment the node has seen the
/// connection close.
const SLOT_ATTEMPTS: u32 = 300;
const SLOT_POLL: Duration = Duration::from_millis(100);

/// The reconnect test polls every 5 ms for up to `RECONNECT_ATTEMPTS` (30 s):
/// a hang guard only.
const RECONNECT_ATTEMPTS: u32 = 6000;

async fn serve(extra_args: &[&str]) -> Served {
    serve_as(extra_args, &crate::common::test_node_keypair())
        .await
        .0
}

/// Starts a node that serves `/pigeon/mailbox/1` with the given identity and
/// returns it with its event feed.
async fn serve_as(
    extra_args: &[&str],
    keypair: &NodeKeypair,
) -> (Served, mpsc::UnboundedReceiver<NodeEvent>) {
    serve_v1_as(extra_args, Arc::new(MemoryConfirmState::new()), keypair).await
}

/// Sends the probe request (a read challenge, which any peer may ask for and
/// needs no proof) and reports whether the node answered it. A request over the
/// rate limit gets no answer: the node ends the stream.
async fn is_answered(client: &mut TestClient, node: PeerId) -> bool {
    client
        .request_v1(node, probe_request())
        .await
        .is_ok_and(|response| is_probe_answer(&response))
}

/// How many of `requests` probes the node answers on this connection, one after
/// the other. A request over the rate limit gets no answer.
async fn answered_of(client: &mut TestClient, node: PeerId, requests: u32) -> u32 {
    let mut answered = 0;
    for _ in 0..requests {
        if is_answered(client, node).await {
            answered += 1;
        }
    }
    answered
}

/// Whether `answered` stays within what a bucket of `burst` and one request per
/// second can have answered after `seconds`. Time only raises the bound, so a
/// slow machine can never fail a test that asserts "at most this many" (the
/// refill arithmetic itself is proven with injected time in `request_limiter.rs`).
fn within_rate(answered: u32, burst: u32, seconds: f64) -> bool {
    f64::from(answered) <= f64::from(burst) + seconds
}

/// The connection that floods is cut off to its burst plus what the rate earns
/// in the time the test took, whatever the speed of the machine, and another
/// connection has a bucket of its own.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_over_its_request_rate_is_not_served_and_others_are() {
    const BURST: u32 = 3;
    const FLOOD: u32 = 30;
    let node = serve(&["--requests-per-second", "1", "--request-burst", "3"]).await;
    let started = Instant::now();
    let mut greedy = TestClient::new();
    let greedy_peer = greedy.connect(&node.addr).await;
    // The burst is there from the first instant: it is never refused.
    assert_eq!(answered_of(&mut greedy, greedy_peer, BURST).await, BURST);
    // A flood of 10 times the burst: without a limiter every request would be
    // answered; with one, only what the rate earned meanwhile.
    let answered = BURST + answered_of(&mut greedy, greedy_peer, FLOOD).await;
    let seconds = started.elapsed().as_secs_f64();
    assert!(
        within_rate(answered, BURST, seconds),
        "{answered} of {} requests answered in {seconds:.2}s: the connection was not limited",
        BURST + FLOOD
    );

    // Another connection has a bucket of its own, full whatever greedy spent.
    let mut calm = TestClient::new();
    let calm_peer = calm.connect(&node.addr).await;
    assert_eq!(answered_of(&mut calm, calm_peer, BURST).await, BURST);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_source_prefix_over_its_share_is_refused_while_a_member_keeps_being_served() {
    let node = serve(&[
        "--max-incoming-per-prefix",
        "2",
        "--max-pending-per-prefix",
        "2",
        "--peer-reserved-slots",
        "0",
    ])
    .await;
    let mut member = TestClient::new();
    let member_peer = member.connect(&node.addr).await;
    let mut second = TestClient::new();
    assert!(second.try_connect(&node.addr).await);

    // Every client of this test comes from 127.0.0.1: one prefix. A flood of
    // new connections from it is refused.
    for _ in 0..5 {
        let mut stranger = TestClient::new();
        assert!(!stranger.try_connect(&node.addr).await);
    }
    // The member that was already connected is served as before.
    assert!(is_answered(&mut member, member_peer).await);

    // When a connection closes, its slot is free again.
    drop(second);
    let mut newcomer = TestClient::new();
    let mut admitted = false;
    for _ in 0..SLOT_ATTEMPTS {
        if newcomer.try_connect(&node.addr).await {
            admitted = true;
            break;
        }
        tokio::time::sleep(SLOT_POLL).await;
    }
    assert!(admitted, "the slot of the closed connection was not freed");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_third_connection_is_refused_when_the_incoming_per_peer_and_per_prefix_limits_are_all_two()
 {
    // On loopback every client shares one source prefix, so this cannot tell
    // the total apart from the per-prefix share; `tests/integration/connection_gate.rs`
    // shows the total on its own, and the config tests show the flag's value
    // reaches the gate.
    let node = serve(&[
        "--max-incoming-connections",
        "2",
        "--max-connections-per-peer",
        "2",
        "--max-incoming-per-prefix",
        "2",
        "--max-pending-per-prefix",
        "2",
        // The IPv6 caps sit between the prefix share and the total, which is 2 here.
        "--max-incoming-per-ipv6-48",
        "2",
        "--max-incoming-per-ipv6-32",
        "2",
        "--max-pending-per-ipv6-48",
        "2",
        "--max-pending-per-ipv6-32",
        "2",
        "--peer-reserved-slots",
        "0",
    ])
    .await;
    let (mut first, mut second, mut third) =
        (TestClient::new(), TestClient::new(), TestClient::new());
    assert!(first.try_connect(&node.addr).await);
    assert!(second.try_connect(&node.addr).await);
    // The node may close a connection right after its handshake, so the
    // refusal shows either at the dial or in the first request.
    let peer = common::peer_of(&node.addr);
    let third_served = third.try_connect(&node.addr).await && is_answered(&mut third, peer).await;
    assert!(!third_served, "a third incoming connection was served");
    assert!(is_answered(&mut first, peer).await);
}

/// One slot, a burst of 5 and 1 request per second: a client that reconnects as
/// fast as the node lets it must still stay within `slots x (burst + rate x t)`.
/// Before the bucket of a closed connection was kept, every reconnect brought a
/// fresh burst (1980 requests in 2 s in the security review's probe). The
/// number of reconnects is fixed, not the time: a slow machine only raises the
/// bound.
#[tokio::test(flavor = "multi_thread")]
async fn reconnecting_does_not_bring_back_the_burst() {
    const BURST: u32 = 5;
    const RECONNECTS: u32 = 6;
    let node = serve(&[
        "--requests-per-second",
        "1",
        "--request-burst",
        "5",
        "--max-incoming-per-prefix",
        "1",
        "--max-pending-per-prefix",
        "1",
        "--peer-reserved-slots",
        "0",
    ])
    .await;
    let peer = common::peer_of(&node.addr);
    let started = Instant::now();
    let mut served = 0;
    for _ in 0..RECONNECTS {
        let mut client = TestClient::new();
        // The previous connection's slot is free once the node saw it close.
        let mut connected = false;
        for _ in 0..RECONNECT_ATTEMPTS {
            if client.try_connect(&node.addr).await {
                connected = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(connected, "could not reconnect");
        served += answered_of(&mut client, peer, BURST).await;
    }
    let seconds = started.elapsed().as_secs_f64();
    println!("reconnect cycling: served={served} reconnects={RECONNECTS} in {seconds:.2}s");
    // The bucket started after `started`, so the earned part is below
    // `rate x seconds`; whole requests only.
    assert!(
        within_rate(served, BURST, seconds),
        "served {served} in {seconds:.2}s over {RECONNECTS} reconnects, the bound is {BURST} plus the seconds"
    );
    // Not vacuous: the first connection had its whole burst.
    assert!(served >= BURST, "the burst was refused ({served} served)");
}

/// Starts B, which lists the identity of A (or does not), and sends it 60
/// requests on one connection as A; returns how many B answered and how many
/// seconds the run took. A request that was rate limited gets no answer. B's
/// rate is the slowest the flags allow (1 request per second, burst 1), so
/// only the listing can explain 60 answers.
async fn requests_answered_for_sixty(b_lists_a: bool) -> (u32, f64) {
    const REQUESTS: u32 = 60;
    let a_keypair = crate::common::test_node_keypair();
    let a_peer = a_keypair.public().to_peer_id();
    // B lists A at an address nobody listens on: the listing is what matters,
    // because it is the authenticated peer id that exempts A's requests.
    let a_listing = format!("/ip4/127.0.0.1/tcp/9/p2p/{a_peer}");
    let mut b_args: Vec<&str> = vec!["--requests-per-second", "1", "--request-burst", "1"];
    if b_lists_a {
        b_args.extend(["--peer", &a_listing, "--redial-secs", "3600"]);
    }
    let (b, _b_events) = serve_as(&b_args, &crate::common::test_node_keypair()).await;
    let started = Instant::now();
    let mut as_a = TestClient::with_keypair(&a_keypair);
    let b_peer = as_a.connect(&b.addr).await;
    let answered = answered_of(&mut as_a, b_peer, REQUESTS).await;
    (answered, started.elapsed().as_secs_f64())
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_from_a_configured_peer_are_not_rate_limited() {
    let (answered, _) = requests_answered_for_sixty(true).await;
    assert_eq!(answered, 60, "a request of the listed peer was dropped");
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_are_rate_limited_when_the_receiver_does_not_list_the_sender() {
    let (answered, seconds) = requests_answered_for_sixty(false).await;
    assert!(
        within_rate(answered, 1, seconds),
        "B answered {answered} of 60 in {seconds:.2}s: the exemption must come from the listing"
    );
    // Not vacuous: the burst of the first request is never refused.
    assert!(answered >= 1, "B answered nothing");
}
