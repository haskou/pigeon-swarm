// SPDX-License-Identifier: AGPL-3.0-only
//! Whole nodes and their relays: a node that nobody can reach finds relays by itself, and a
//! node that names it behind one of them gets through for a moment.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use clap::Parser as _;
use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use pigeon_node::{
    config::Config,
    node::{Node, NodeEvent},
};
use tokio::{sync::mpsc, task::JoinHandle};

use super::*;
use crate::common::{
    fixture::next_node_identity,
    relay_peer::{HOP_PROTOCOL, OK},
};

/// The most that an honest connection through a relay may need: the least that a relay can
/// be set to carry.
const LEAST_CIRCUIT: u64 = 48 * 1024;

/// A few ticks of the nodes of these tests, which look at their peers every second.
const SOME_TICKS: Duration = Duration::from_secs(4);

/// A whole node in this process.
struct Running {
    id: PeerId,
    address: Multiaddr,
    relayed_bytes: Arc<AtomicU64>,
    events: mpsc::UnboundedReceiver<NodeEvent>,
    task: JoinHandle<()>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Running {
    async fn start(host: u8, options: &[&str]) -> Self {
        let listen = format!("/ip4/127.{host}.0.1/tcp/0");
        let common = ["pigeon-node", "--redial-secs", "1", "--listen", &listen];
        let config = Config::try_parse_from(common.iter().chain(options)).unwrap();
        config.validate().unwrap();
        let identity = next_node_identity();
        let node = Node::with_identity(&config, &identity.keypair, &identity.own).unwrap();
        let relayed_bytes = node.relayed_bytes();
        let (sender, mut events) = mpsc::unbounded_channel();
        let task = tokio::spawn(node.run(std::future::pending(), sender));
        let first = tokio::time::timeout(WAIT, events.recv()).await.unwrap();
        let Some(NodeEvent::Listening(address)) = first else {
            panic!("the node does not listen: {first:?}");
        };
        Self {
            id: identity.peer_id(),
            address,
            relayed_bytes,
            events,
            task,
        }
    }

    /// A relay that others reach at a named address.
    async fn relay(host: u8) -> Self {
        let options = [
            "--relay-server",
            "true",
            "--public-address",
            "/ip4/203.0.114.7/tcp/4001",
        ];
        Self::start(host, &options).await
    }

    fn relayed(&self) -> u64 {
        self.relayed_bytes.load(Ordering::SeqCst)
    }

    /// What the node says about itself to `peer`.
    async fn told(&self, peer: &RawClient) -> Vec<u8> {
        let stream = negotiate(peer.open().await.unwrap(), IDENTIFY).await;
        let mut told = Vec::new();
        stream.unwrap().read_to_end(&mut told).await.unwrap();
        told
    }

    /// Waits until the node tells `peer` that it is found at `places` relays of `relays`.
    async fn is_found_at(&self, peer: &RawClient, relays: &[&Self], places: usize) -> bool {
        let deadline = Instant::now() + 2 * SOME_TICKS;
        while Instant::now() < deadline {
            let told = self.told(peer).await;
            let found = relays.iter().filter(|relay| names(&told, relay.id));
            if found.count() == places {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        false
    }
}

/// Whether `told` holds an address behind `relay`.
fn names(told: &[u8], relay: PeerId) -> bool {
    let behind = Multiaddr::empty()
        .with(Protocol::P2p(relay))
        .with(Protocol::P2pCircuit)
        .to_vec();
    told.windows(behind.len()).any(|part| part == behind)
}

async fn proven(node: &Running) -> RawClient {
    let client = RawClient::connect_tcp_as(&node.address, &FAST_153.keypair()).await;
    assert_answered(&client, &FAST_153).await;
    client
}

#[tokio::test]
async fn a_node_that_nobody_can_reach_is_found_at_three_relays_and_the_others_at_none() {
    let relays = [
        Running::relay(1).await,
        Running::relay(2).await,
        Running::relay(3).await,
        Running::relay(4).await,
    ];
    let relays: Vec<&Running> = relays.iter().collect();
    let peers: Vec<String> = relays
        .iter()
        .map(|relay| relay.address.to_string())
        .collect();
    let peers = peers.join(",");

    let guest = Running::start(0, &["--peer", &peers]).await;
    let client = proven(&guest).await;
    assert!(guest.is_found_at(&client, &relays, 3).await);

    tokio::time::sleep(SOME_TICKS).await;
    assert!(guest.is_found_at(&client, &relays, 3).await, "no fourth");
}

#[tokio::test]
async fn a_node_that_others_can_reach_or_that_wants_no_relay_asks_none() {
    let relay = Running::relay(1).await;
    let peer = relay.address.to_string();
    let public = "/ip4/203.0.114.9/tcp/4001";
    let named = Running::start(0, &["--peer", &peer, "--public-address", public]).await;
    let alone = Running::start(0, &["--peer", &peer, "--relays", "0"]).await;
    let guest = Running::start(0, &["--peer", &peer]).await;

    let client = proven(&guest).await;
    assert!(guest.is_found_at(&client, &[&relay], 1).await);

    tokio::time::sleep(SOME_TICKS).await;
    for node in [named, alone] {
        let told = node.told(&proven(&node).await).await;
        assert!(!names(&told, relay.id));
    }
}

#[tokio::test]
async fn a_relay_that_refuses_is_asked_once_and_another_one_gives_the_place() {
    let refuses = FreeRelay::start(1, &FAST_34, true).await;
    let grants = FreeRelay::start(2, &FAST_77, false).await;
    let peers = format!("{},{}", refuses.address, grants.address);

    let guest = Running::start(0, &["--relays", "1", "--peer", &peers]).await;
    let client = proven(&guest).await;
    tokio::time::sleep(2 * SOME_TICKS).await;

    let told = guest.told(&client).await;
    assert!(names(&told, grants.id), "the node holds no place");
    // Which relay is asked first depends on which one says first what it is.
    assert!(refuses.asked() <= 1, "asked {} times", refuses.asked());
    assert_eq!(grants.asked(), 1);
}

#[tokio::test]
async fn two_nodes_meet_through_a_relay_for_a_moment_and_all_three_count_its_bytes() {
    let relay = Running::relay(1).await;
    let at_the_relay = relay.address.to_string();
    let guest = Running::start(0, &["--peer", &at_the_relay]).await;
    let client = proven(&guest).await;
    assert!(guest.is_found_at(&client, &[&relay], 1).await);

    let behind = format!("{at_the_relay}/p2p-circuit/p2p/{}", guest.id);
    let mut caller = Running::start(0, &["--peer", &behind]).await;
    let deadline = Instant::now() + 2 * SOME_TICKS;
    let mut counted = [0; 3];
    let mut quiet = 0;
    // Until the circuit carried something and then nothing more for a second.
    while Instant::now() < deadline && quiet < 5 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let now = [&relay, &guest, &caller].map(Running::relayed);
        quiet = if now == counted && now[0] > 0 {
            quiet + 1
        } else {
            0
        };
        counted = now;
    }

    let [by_the_relay, by_the_guest, by_the_caller] = counted;
    println!("an honest circuit carried {by_the_relay} bytes");
    assert!(by_the_relay > 0, "no circuit");
    // The guest ends the circuit, and what the caller sends at that moment is lost.
    assert!(by_the_caller > 0, "the caller counts nothing");
    assert!(
        (1..=by_the_relay).contains(&by_the_guest),
        "{by_the_guest} at an end, {by_the_relay} at the relay"
    );
    assert!(by_the_relay < LEAST_CIRCUIT, "{by_the_relay} bytes");

    // The caller is connected to the relay and to nobody else.
    let mut connected = Vec::new();
    while let Ok(event) = caller.events.try_recv() {
        connected.push(event);
    }
    assert!(!connected.contains(&NodeEvent::PeerConnected(guest.id)));
    assert!(connected.contains(&NodeEvent::PeerConnected(relay.id)));

    // One circuit, and none at the next ticks.
    tokio::time::sleep(SOME_TICKS).await;
    assert!(relay.relayed() < 2 * by_the_relay, "a second circuit");
}

/// Its two peers are on this machine, so nobody told it an address that others can reach. The
/// relay would carry the connection for 30 seconds.
#[tokio::test]
async fn a_node_that_knows_no_address_to_name_ends_a_relayed_connection_once_it_is_proven() {
    let relay = Running::relay(1).await;
    let guest = Running::start(0, &["--peer", &relay.address.to_string()]).await;
    let client = proven(&guest).await;
    assert!(guest.is_found_at(&client, &[&relay], 1).await);
    let caller = RelayPeer::connect(&relay.address, &FAST_252).await;
    let through = circuit(&caller, guest.id).await.expect("no circuit");
    let mut caller = connect_over(through, &FAST_252).await.unwrap();

    assert_answered(&caller, &FAST_252).await;

    assert!(caller.closed_within(ROOM).await);
}

#[tokio::test]
async fn a_guest_that_asks_on_a_new_connection_has_its_older_one_closed_by_the_relay() {
    let relay = Running::relay(1).await;
    let mut older = RelayPeer::connect(&relay.address, &FAST_252).await;
    assert!(
        relay
            .told(&older.client)
            .await
            .windows(HOP_PROTOCOL.len())
            .any(|part| part == HOP_PROTOCOL.as_bytes()),
        "the node is no relay"
    );
    assert_eq!(older.reserve().await.ok(), Some(OK));
    let mut newer = RelayPeer::connect(&relay.address, &FAST_252).await;

    assert_eq!(newer.reserve().await.ok(), Some(OK));

    assert!(older.client.closed_within(ROOM).await);
    assert!(!newer.client.closed_within(Duration::from_millis(500)).await);
    let caller = RelayPeer::connect(&relay.address, &FAST_77).await;
    let through = tokio::time::timeout(WAIT, caller.circuit_to(&mut newer)).await;
    assert!(
        through.unwrap().is_ok(),
        "the place is on the new connection"
    );
}
