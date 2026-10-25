// SPDX-License-Identifier: AGPL-3.0-only
//! The connection and request limits on a real in-process node over loopback
//! TCP (PS-128, spec §4.5): a connection over its request rate is not served,
//! another connection is unaffected, and a source prefix over its share of
//! connections is refused while an established member keeps being served.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use common::{
    TestClient, is_probe_answer, probe_request,
    served::{Served, serve_v1_as},
};
use libp2p::{PeerId, identity::Keypair};
use pigeon_node::{mailbox_v1::replay::NoConfirms, node::NodeEvent};
use tokio::sync::mpsc;

async fn serve(extra_args: &[&str]) -> Served {
    serve_as(extra_args, Keypair::generate_ed25519()).await.0
}

/// Starts a node that serves `/pigeon/mailbox/1` with the given identity and
/// returns it with its event feed.
async fn serve_as(
    extra_args: &[&str],
    keypair: Keypair,
) -> (Served, mpsc::UnboundedReceiver<NodeEvent>) {
    serve_v1_as(extra_args, Arc::new(NoConfirms), keypair).await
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

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_over_its_request_rate_is_not_served_and_others_are() {
    let node = serve(&["--requests-per-second", "1", "--request-burst", "3"]).await;
    let mut greedy = TestClient::new();
    let greedy_peer = greedy.connect(&node.addr).await;
    for _ in 0..3 {
        assert!(is_answered(&mut greedy, greedy_peer).await);
    }
    // The fourth request in the same instant finds the bucket empty: the node
    // ends the stream without an answer.
    assert!(!is_answered(&mut greedy, greedy_peer).await);

    // Another connection has a bucket of its own.
    let mut calm = TestClient::new();
    let calm_peer = calm.connect(&node.addr).await;
    assert!(is_answered(&mut calm, calm_peer).await);

    // One second later the greedy connection has earned a request back.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(is_answered(&mut greedy, greedy_peer).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_source_prefix_over_its_share_is_refused_while_a_member_keeps_being_served() {
    let node = serve(&["--max-incoming-per-prefix", "2"]).await;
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
    for _ in 0..50 {
        if newcomer.try_connect(&node.addr).await {
            admitted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(admitted, "the slot of the closed connection was not freed");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_third_connection_is_refused_when_the_incoming_per_peer_and_per_prefix_limits_are_all_two()
 {
    // On loopback every client shares one source prefix, so this cannot tell
    // the total apart from the per-prefix share; `tests/connection_gate.rs`
    // shows the total on its own, and the config tests show the flag's value
    // reaches the gate.
    let node = serve(&[
        "--max-incoming-connections",
        "2",
        "--max-connections-per-peer",
        "2",
        "--max-incoming-per-prefix",
        "2",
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
/// fresh burst (1980 requests in 2 s in the security review's probe).
#[tokio::test(flavor = "multi_thread")]
async fn reconnecting_does_not_bring_back_the_burst() {
    const BURST: u32 = 5;
    let node = serve(&[
        "--requests-per-second",
        "1",
        "--request-burst",
        "5",
        "--max-incoming-per-prefix",
        "1",
    ])
    .await;
    let peer = common::peer_of(&node.addr);
    let started = Instant::now();
    let mut served = 0_u32;
    let mut cycles = 0_u32;
    while started.elapsed() < Duration::from_secs(2) {
        let mut client = TestClient::new();
        // The previous connection's slot is free once the node saw it close.
        let mut connected = false;
        for _ in 0..200 {
            if client.try_connect(&node.addr).await {
                connected = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(connected, "could not reconnect");
        for _ in 0..BURST {
            if is_answered(&mut client, peer).await {
                served += 1;
            }
        }
        cycles += 1;
    }
    let seconds = started.elapsed().as_secs_f64();
    println!("reconnect cycling: served={served} cycles={cycles} in {seconds:.2}s");
    // The bucket started after `started`, so the earned part is below
    // `rate x seconds`; whole requests only.
    let bound = f64::from(BURST) + seconds;
    assert!(
        f64::from(served) <= bound,
        "served {served} in {seconds:.2}s over {cycles} reconnects, the bound is {bound:.2}"
    );
    assert!(
        cycles > 3,
        "the test must actually reconnect ({cycles} cycles)"
    );
}

/// Starts B, which lists the identity of A (or does not), and sends it 60
/// requests on one connection as A; returns how many B answered. A request that
/// was rate limited gets no answer.
async fn requests_answered_for_sixty(b_lists_a: bool) -> usize {
    const REQUESTS: usize = 60;
    let a_keypair = Keypair::generate_ed25519();
    let a_peer = a_keypair.public().to_peer_id();
    // B lists A at an address nobody listens on: the listing is what matters,
    // because it is the authenticated peer id that exempts A's requests.
    let a_listing = format!("/ip4/127.0.0.1/tcp/9/p2p/{a_peer}");
    let b_args: Vec<&str> = if b_lists_a {
        vec!["--peer", &a_listing, "--redial-secs", "3600"]
    } else {
        vec![]
    };
    let (b, _b_events) = serve_as(&b_args, Keypair::generate_ed25519()).await;
    let mut as_a = TestClient::with_keypair(a_keypair);
    let b_peer = as_a.connect(&b.addr).await;
    let mut answered = 0;
    for _ in 0..REQUESTS {
        if is_answered(&mut as_a, b_peer).await {
            answered += 1;
        }
    }
    answered
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_from_a_configured_peer_are_not_rate_limited() {
    assert_eq!(
        requests_answered_for_sixty(true).await,
        60,
        "a request of the listed peer was dropped"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_are_rate_limited_when_the_receiver_does_not_list_the_sender() {
    let answered = requests_answered_for_sixty(false).await;
    assert!(
        answered < 60,
        "B answered {answered} of 60: the exemption must come from the listing"
    );
}
