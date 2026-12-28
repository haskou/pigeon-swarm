// SPDX-License-Identifier: AGPL-3.0-only
//! The circuit relay of the public swarm on real connections (networks design section
//! 4.3.5): who is offered it, that the numbers of the node hold on the wire, and that the
//! node counts what it passes on. The library that carries a circuit has its own tests in
//! `tests/relay_patch.rs`.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use clap::Parser as _;
use libp2p::{
    Multiaddr,
    core::muxing::SubstreamBox,
    futures::{AsyncReadExt as _, AsyncWriteExt as _, StreamExt as _},
    swarm::SwarmEvent,
};
use pigeon_node::{
    config::Config,
    node::{SwarmRelay, SwarmTimeouts},
    relay::{
        admission::GivenReservations,
        limits::{RelayLimits, RelaySettings},
        server::RelayServer,
    },
};
use tokio::{sync::mpsc::unbounded_channel, task::JoinHandle};

use crate::common::{
    WAIT,
    client_swarm::relay_swarm,
    fixture::next_node_identity,
    proof_peer::{FAST_77, FAST_153, FAST_252, negotiate},
    raw_streams::{RawClient, is_refused},
    relay_peer::{HOP_PROTOCOL, OK, RESOURCE_LIMIT_EXCEEDED, RelayPeer, announced_limit},
    test_keypair,
};

const IDENTIFY: &str = "/ipfs/id/1.0.0";
const MAILBOX: &str = "/pigeon/mailbox/1";

/// The bytes that a circuit of these tests carries.
const CAP: u32 = 48 * 1024;

const SETTINGS: RelaySettings = RelaySettings {
    max_reservations: 32,
    max_circuits: 16,
    circuit_secs: 30,
    circuit_bytes: CAP,
    reservation_secs: 15 * 60,
    reservation_burst: 8,
    reservations_per_minute: 1,
    circuit_burst: 4,
    circuits_per_minute: 2,
};

/// The public swarm of a node that others can reach, as a relay or not.
struct Relay {
    address: Multiaddr,
    relayed_bytes: Arc<AtomicU64>,
    reserved: GivenReservations,
    /// Ends the connections to a peer.
    disconnect: tokio::sync::mpsc::UnboundedSender<libp2p::PeerId>,
    running: JoinHandle<()>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.running.abort();
    }
}

impl Relay {
    async fn start(on: bool) -> Self {
        let config = Config::try_parse_from(["pigeon-node"]).unwrap();
        let gate = config.gate_config().unwrap();
        let relayed_bytes = Arc::new(AtomicU64::new(0));
        let reserved = GivenReservations::default();
        let server = RelayServer {
            limits: RelayLimits::new(SETTINGS).unwrap(),
            prefixes: gate.limits.prefixes,
            relayed_bytes: Arc::clone(&relayed_bytes),
            reserved: reserved.clone(),
            replaced: unbounded_channel().0,
        };
        let relay = SwarmRelay {
            server: on.then_some(server),
            ..SwarmRelay::default()
        };
        let timeouts = SwarmTimeouts {
            request: config.request_timeout(),
            idle_connection: config.idle_connection_timeout(),
        };
        let streams = config.streams_per_connection_cap();
        let mut swarm = relay_swarm(&next_node_identity(), timeouts, gate, streams, relay);
        swarm.add_external_address("/ip4/203.0.114.7/tcp/4001".parse().unwrap());
        swarm
            .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .unwrap();
        let address = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                break address;
            }
        };
        let (disconnect, mut leaving) = tokio::sync::mpsc::unbounded_channel();
        let running = tokio::spawn(async move {
            loop {
                tokio::select! {
                    Some(peer) = leaving.recv() => swarm.disconnect_peer_id(peer).unwrap(),
                    _ = swarm.select_next_some() => {}
                }
            }
        });
        Self {
            address,
            relayed_bytes,
            reserved,
            disconnect,
            running,
        }
    }

    fn relayed_bytes(&self) -> u64 {
        self.relayed_bytes.load(Ordering::SeqCst)
    }
}

/// Runs `exchange` and fails the test instead of hanging.
async fn within<T>(exchange: impl Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, exchange)
        .await
        .expect("the exchange did not finish in time")
}

/// What the relay tells a proven peer about itself.
async fn identity_of_the_relay(peer: &RelayPeer) -> Vec<u8> {
    let stream = peer.client.open().await.unwrap();
    let mut stream = negotiate(stream, IDENTIFY).await.unwrap();
    let mut told = Vec::new();
    stream.read_to_end(&mut told).await.unwrap();
    told
}

fn names(told: &[u8], protocol: &str) -> bool {
    told.windows(protocol.len())
        .any(|window| window == protocol.as_bytes())
}

#[tokio::test]
async fn a_node_is_a_relay_only_when_it_was_started_as_one() {
    let mut seen = Vec::new();
    for on in [true, false] {
        let relay = Relay::start(on).await;
        let peer = within(RelayPeer::connect(&relay.address, &FAST_252)).await;
        let told = within(identity_of_the_relay(&peer)).await;
        assert!(names(&told, IDENTIFY), "the answer of the node is complete");
        let reserved = within(peer.reserve()).await.ok();
        seen.push((names(&told, HOP_PROTOCOL), reserved));
    }
    assert_eq!(seen, [(true, Some(OK)), (false, None)]);
}

#[tokio::test]
async fn a_proven_node_gets_a_place_with_the_limits_of_the_settings_and_nobody_else_can_ask() {
    let relay = Relay::start(true).await;
    // A connection that proved nothing yet.
    let stranger = RawClient::connect_tcp_as(&relay.address, &test_keypair()).await;
    let stream = stranger.open().await.unwrap();
    assert!(within(is_refused(stream, HOP_PROTOCOL)).await.unwrap());

    // The first stream of a client makes its connection one of a client.
    let client = RawClient::connect_tcp_as(&relay.address, &test_keypair()).await;
    let _request = within(negotiate(client.open().await.unwrap(), MAILBOX))
        .await
        .unwrap();
    let stream = client.open().await.unwrap();
    assert!(within(is_refused(stream, HOP_PROTOCOL)).await.unwrap());

    let node = within(RelayPeer::connect(&relay.address, &FAST_252)).await;
    let (status, answer) = within(node.ask_for_a_place()).await.unwrap();
    assert_eq!(status, OK);
    let limit = announced_limit(30, CAP.into());
    let announced = answer.windows(limit.len()).any(|part| part == limit);
    assert!(announced, "30 seconds and 48 KiB are not in {answer:?}");
}

/// The peers that hold a reservation, once there are `count` of them.
async fn reserved_by(relay: &Relay, count: usize) -> Vec<libp2p::PeerId> {
    within(async {
        loop {
            let live = relay.reserved.live();
            if live.len() == count {
                return live.into_iter().map(|(_, peer)| peer).collect();
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
}

/// A target of the forwarding between members is a peer with a reservation, for as long
/// as the relay keeps it.
#[tokio::test]
async fn the_connections_with_a_place_are_shown_until_they_end() {
    let relay = Relay::start(true).await;
    let first = within(RelayPeer::connect(&relay.address, &FAST_252)).await;
    let second = within(RelayPeer::connect(&relay.address, &FAST_153)).await;
    assert_eq!(relay.reserved.live(), []);
    assert_eq!(within(first.reserve()).await.ok(), Some(OK));
    assert_eq!(within(second.reserve()).await.ok(), Some(OK));
    // A renewal is the same place.
    assert_eq!(within(first.reserve()).await.ok(), Some(OK));
    assert_eq!(reserved_by(&relay, 2).await, [first.id, second.id]);
    assert_eq!(format!("{:?}", relay.reserved), "GivenReservations(2)");

    relay.disconnect.send(first.id).unwrap();

    assert_eq!(reserved_by(&relay, 1).await, [second.id]);
}

#[tokio::test]
async fn a_circuit_refused_by_a_limit_leaves_the_connection_and_its_circuits_open() {
    let relay = Relay::start(true).await;
    let mut target = within(RelayPeer::connect(&relay.address, &FAST_252)).await;
    let source = within(RelayPeer::connect(&relay.address, &FAST_153)).await;
    assert_eq!(within(target.reserve()).await.ok(), Some(OK));
    let (mut near, mut far) = within(source.circuit_to(&mut target)).await.unwrap();

    // One source has one circuit to one target.
    let second = within(source.call(target.id)).await.unwrap().0;

    assert_eq!(second, RESOURCE_LIMIT_EXCEEDED);
    let mut word = [0; 5];
    within(async {
        near.write_all(b"still").await.unwrap();
        near.flush().await.unwrap();
        far.read_exact(&mut word).await.unwrap();
    })
    .await;
    assert_eq!(&word, b"still");
}

/// How many bytes still come on `stream`, however it ends.
async fn count_the_rest(mut stream: SubstreamBox) -> u64 {
    let mut read = 0;
    let mut chunk = vec![0; 16 * 1024];
    while let Ok(length @ 1..) = stream.read(&mut chunk).await {
        read += length as u64;
    }
    read
}

/// What went through a circuit whose ends send this many bytes and then close: to the
/// target, to the source, and by the count of the relay.
async fn carried(from_source: u32, from_target: u32) -> (u64, u64, u64) {
    let relay = Relay::start(true).await;
    let mut target = within(RelayPeer::connect(&relay.address, &FAST_252)).await;
    let source = within(RelayPeer::connect(&relay.address, &FAST_153)).await;
    assert_eq!(within(target.reserve()).await.ok(), Some(OK));
    let (mut near, mut far) = within(source.circuit_to(&mut target)).await.unwrap();
    within(async {
        for (stream, length) in [(&mut near, from_source), (&mut far, from_target)] {
            // A relay that ended the circuit takes no more bytes.
            let _ = stream.write_all(&vec![0x5a; length as usize]).await;
            let _ = stream.close().await;
        }
        let (to_target, to_source) = tokio::join!(count_the_rest(far), count_the_rest(near));
        (to_target, to_source, relay.relayed_bytes())
    })
    .await
}

#[tokio::test]
async fn a_circuit_carries_the_bytes_of_the_settings_and_not_one_more() {
    for (from_source, from_target) in [(CAP + 1, 0), (0, CAP + 1), (CAP / 4, 3 * CAP / 4 + 1)] {
        let (to_target, to_source, counted) = carried(from_source, from_target).await;
        let arrived = to_target + to_source;
        assert!(arrived <= CAP.into(), "{arrived} of {CAP} bytes arrived");
        assert_eq!(counted, CAP.into(), "{from_source} and {from_target}");
    }
    for (from_source, from_target) in [(CAP, 0), (0, CAP), (CAP / 4, 3 * CAP / 4)] {
        assert_eq!(
            carried(from_source, from_target).await,
            (from_source.into(), from_target.into(), CAP.into())
        );
    }
}

#[tokio::test]
async fn the_count_moves_by_the_bytes_of_a_circuit_and_by_nothing_else() {
    let relay = Relay::start(true).await;
    let mut target = within(RelayPeer::connect(&relay.address, &FAST_77)).await;
    let source = within(RelayPeer::connect(&relay.address, &FAST_153)).await;
    assert_eq!(within(target.reserve()).await.ok(), Some(OK));
    // The proofs, this answer and the reservation went over direct connections.
    within(identity_of_the_relay(&source)).await;
    assert_eq!(relay.relayed_bytes(), 0);

    let (mut near, mut far) = within(source.circuit_to(&mut target)).await.unwrap();
    assert_eq!(relay.relayed_bytes(), 0, "a circuit that carried nothing");
    within(async {
        near.write_all(&[1; 700]).await.unwrap();
        near.close().await.unwrap();
        far.write_all(&[2; 41]).await.unwrap();
        far.close().await.unwrap();
        assert_eq!(count_the_rest(far).await, 700);
        assert_eq!(count_the_rest(near).await, 41);
    })
    .await;

    assert_eq!(relay.relayed_bytes(), 741);
    within(identity_of_the_relay(&source)).await;
    assert_eq!(relay.relayed_bytes(), 741);
}
