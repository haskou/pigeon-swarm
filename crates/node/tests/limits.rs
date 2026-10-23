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

use clap::Parser as _;
use common::{TestClient, WAIT, random_mailbox};
use libp2p::{Multiaddr, identity::Keypair};
use pigeon_node::{
    auth::DenyAll,
    config::Config,
    node::{Node, NodeEvent},
    store::{MailboxStore as _, MemoryMailboxStore, StoreLimits},
};
use pigeon_proto::mailbox::{Put, Request, Response};
use tokio::sync::{mpsc, oneshot};

const STORE_LIMITS: StoreLimits = StoreLimits {
    max_total_bytes: 1 << 20,
    max_blobs_per_mailbox: 1000,
};

/// A running node; dropping it stops the node.
struct Served {
    addr: Multiaddr,
    store: Arc<MemoryMailboxStore>,
    _stop: oneshot::Sender<()>,
}

async fn serve(extra_args: &[&str]) -> Served {
    serve_as(extra_args, Keypair::generate_ed25519()).await.0
}

/// Starts a node with the given identity and returns it with its event feed.
async fn serve_as(
    extra_args: &[&str],
    keypair: Keypair,
) -> (Served, mpsc::UnboundedReceiver<NodeEvent>) {
    let mut args = vec!["pigeon-node", "--listen", "/ip4/127.0.0.1/tcp/0"];
    args.extend_from_slice(extra_args);
    let config = Config::try_parse_from(args).unwrap();
    config.validate().unwrap();
    let store = Arc::new(MemoryMailboxStore::new(STORE_LIMITS));
    let node = Node::with_identity(&config, store.clone(), Arc::new(DenyAll), keypair).unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let (events, mut report) = mpsc::unbounded_channel();
    tokio::spawn(node.run(
        async move {
            let _ = stopped.await;
        },
        events,
    ));
    let addr = loop {
        if let NodeEvent::Listening(addr) = tokio::time::timeout(WAIT, report.recv())
            .await
            .unwrap()
            .unwrap()
        {
            break addr;
        }
    };
    (
        Served {
            addr,
            store,
            _stop: stop,
        },
        report,
    )
}

/// A `Put`, which any peer may send and needs no proof.
fn put() -> Request {
    Request::Put(Put {
        mailbox_id: random_mailbox(),
        blob: vec![1; 10],
        replica: false,
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_over_its_request_rate_is_not_served_and_others_are() {
    let node = serve(&["--requests-per-second", "1", "--request-burst", "3"]).await;
    let mut greedy = TestClient::new();
    let greedy_peer = greedy.connect(&node.addr).await;
    for _ in 0..3 {
        assert_eq!(
            greedy.request(greedy_peer, put()).await.unwrap(),
            Response::Put
        );
    }
    // The fourth request in the same instant finds the bucket empty: the node
    // ends the stream without an answer.
    assert!(greedy.request(greedy_peer, put()).await.is_err());

    // Another connection has a bucket of its own.
    let mut calm = TestClient::new();
    let calm_peer = calm.connect(&node.addr).await;
    assert_eq!(calm.request(calm_peer, put()).await.unwrap(), Response::Put);

    // One second later the greedy connection has earned a request back.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(
        greedy.request(greedy_peer, put()).await.unwrap(),
        Response::Put
    );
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
    assert_eq!(
        member.request(member_peer, put()).await.unwrap(),
        Response::Put
    );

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
    let third_served =
        third.try_connect(&node.addr).await && third.request(peer, put()).await.is_ok();
    assert!(!third_served, "a third incoming connection was served");
    assert_eq!(first.request(peer, put()).await.unwrap(), Response::Put);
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
            if matches!(client.request(peer, put()).await, Ok(Response::Put)) {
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

/// Starts B, which lists `a_identity` (or does not), and A, which lists B and
/// replicates to it; returns A, B and the number of blobs put into A.
async fn replicate_sixty_blobs(b_lists_a: bool) -> (u64, u64) {
    const CLIENTS: usize = 4;
    const PUTS_EACH: usize = 15;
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
    let b_listing = b.addr.to_string();
    let (a, mut a_events) = serve_as(&["--peer", &b_listing, "--replicate"], a_keypair).await;
    loop {
        let event = tokio::time::timeout(WAIT, a_events.recv())
            .await
            .unwrap()
            .unwrap();
        if matches!(event, NodeEvent::PeerConnected(_)) {
            break;
        }
    }
    let a_peer = common::peer_of(&a.addr);
    let mut mailboxes = Vec::new();
    // The clients stay connected together: a client that left would hand its
    // used-up bucket to the next one from the same address.
    let mut clients = Vec::new();
    for _ in 0..CLIENTS {
        // Each client stays inside A's burst; together they are 3 bursts of B's.
        let mut client = TestClient::new();
        client.connect(&a.addr).await;
        for _ in 0..PUTS_EACH {
            let mailbox = random_mailbox();
            let put = Request::Put(Put {
                mailbox_id: mailbox,
                blob: vec![1; 10],
                replica: false,
            });
            assert_eq!(client.request(a_peer, put).await.unwrap(), Response::Put);
            mailboxes.push(mailbox);
        }
        clients.push(client);
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let count = |served: &Served| -> u64 {
        mailboxes
            .iter()
            .map(|mailbox| served.store.blob_count(mailbox).unwrap())
            .sum()
    };
    (count(&a), count(&b))
}

#[tokio::test(flavor = "multi_thread")]
async fn replicas_from_a_configured_peer_are_not_rate_limited() {
    let (at_a, at_b) = replicate_sixty_blobs(true).await;
    assert_eq!(at_a, 60);
    assert_eq!(at_b, 60, "a replica was lost on the way to B");
}

#[tokio::test(flavor = "multi_thread")]
async fn replicas_are_rate_limited_when_the_receiver_does_not_list_the_sender() {
    let (at_a, at_b) = replicate_sixty_blobs(false).await;
    assert_eq!(at_a, 60);
    assert!(
        at_b < 60,
        "B kept {at_b} of 60 replicas: the exemption must come from the listing"
    );
}
