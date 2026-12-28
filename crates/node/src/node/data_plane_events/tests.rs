// SPDX-License-Identifier: AGPL-3.0-only
//! The public network: a target is a node with a live reservation at this one, and the
//! path runs on the connection that holds it. A relay answers at a public address only,
//! so the test gives out the reservation itself.

use std::time::Duration;

use clap::Parser as _;
use libp2p::{
    Multiaddr, PeerId, Swarm, SwarmBuilder,
    futures::StreamExt as _,
    relay::Admission as _,
    swarm::{ConnectionId, SwarmEvent},
    tcp, tls, yamux,
};
use pigeon_crypto::node_pow::{PowDifficulty, verify_node_proof};
use pigeon_net::{
    bulk::{BulkBehaviour, BulkEvent, BulkLimits, BulkStream},
    forwarding::{answer_hop, ask_hop, protocol, read_hop},
};
use pigeon_proto::member_forwarding::{HopCode, HopFrame, HopKind, InnerProtocol};
use tokio::{sync::mpsc, time::timeout};

use super::*;
use crate::{
    config::{Config, NodeProofPolicy},
    identity::{
        proof::test_vectors::{FAST_153, FAST_252, FastKey},
        test_node_identity,
    },
    node_proof::{ConnectionClass, GateEvent, NodeProofGate},
    port_registry::PortRegistry,
    relay::admission::RelayAdmission,
};

/// A guard against a hang, never a pace.
const WAIT: Duration = Duration::from_secs(20);

type Peer = Swarm<NodeProofGate<BulkBehaviour>>;

/// A node with `key` that knows only the bulk streams.
fn peer(key: &FastKey) -> Peer {
    let own = verify_node_proof(&key.public, &key.floor_proof(), PowDifficulty::FLOOR).unwrap();
    let policy = NodeProofPolicy {
        accepted: PowDifficulty::FLOOR,
        deadline: Duration::from_secs(5),
    };
    let bulk = BulkBehaviour::new(vec![protocol()], BulkLimits::for_node(16, 4).unwrap());
    SwarmBuilder::with_existing_identity(key.keypair())
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            tls::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_behaviour(|_| NodeProofGate::new(bulk, policy, own))
        .unwrap()
        .with_swarm_config(|swarm| swarm.with_idle_connection_timeout(WAIT * 2))
        .build()
}

/// Runs `node` as its loop does until `scenario` ends.
async fn while_serving<T>(node: &mut Node, scenario: impl Future<Output = T>) -> T {
    let (events, _reported) = mpsc::unbounded_channel();
    let serving = async {
        loop {
            tokio::select! {
                event = node.swarm.select_next_some() => node.on_swarm_event(event, &events),
                work = node.plane.next_work() => node.work_for_the_plane(work),
            }
        }
    };
    let both = async {
        tokio::select! {
            () = serving => unreachable!("the node serves for ever"),
            value = scenario => value,
        }
    };
    timeout(WAIT, both)
        .await
        .expect("the scenario ended in time")
}

/// Runs `peer` until it knows that its connection is one between nodes.
async fn proven(peer: &mut Peer, address: &Multiaddr) -> (PeerId, ConnectionId) {
    peer.dial(address.clone()).unwrap();
    let mut made = None;
    loop {
        match peer.select_next_some().await {
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                ..
            } => made = Some((peer_id, connection_id)),
            SwarmEvent::Behaviour(GateEvent::NodeVerified { .. }) => return made.unwrap(),
            _ => {}
        }
    }
}

/// A node with `options` that listens, and its address.
async fn listening(options: &[&str]) -> (Config, Node, Multiaddr) {
    let listen = ["pigeon-node", "--listen", "/ip4/127.0.0.1/tcp/0"];
    let config = Config::try_parse_from(listen.iter().chain(options)).unwrap();
    let (keypair, own) = test_node_identity();
    let mut node = Node::with_registry(&config, &keypair, &own, &PortRegistry::new()).unwrap();
    let first = async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = node.swarm.select_next_some().await {
                return address;
            }
        }
    };
    let address = timeout(WAIT, first).await.expect("the node listens");
    (config, node, address)
}

/// The next stream that `peer` opened or was brought.
async fn stream(peer: &mut Peer) -> BulkStream {
    loop {
        if let SwarmEvent::Behaviour(GateEvent::Inner(event)) = peer.select_next_some().await {
            match event {
                BulkEvent::Opened(stream) | BulkEvent::Inbound(stream) => return stream,
                other => panic!("no stream: {other:?}"),
            }
        }
    }
}

async fn run(peer: &mut Peer) {
    loop {
        peer.select_next_some().await;
    }
}

/// What the node answers to a request of `requester` for `target`, which takes a path
/// that comes and gives the `PeerId` that its frame names.
async fn ask(
    (requester, to): (&mut Peer, (PeerId, ConnectionId)),
    target: &mut Peer,
) -> (HopCode, Option<PeerId>) {
    let frame = HopFrame {
        kind: HopKind::Request,
        inner: InnerProtocol::Blocks,
        peer: target.local_peer_id().to_bytes().try_into().unwrap(),
    };
    let bulk = requester.behaviour_mut().inner_mut();
    bulk.open_stream(to.0, to.1, protocol());
    let mut named = None;
    let asking = async {
        let mut stream = stream(requester).await;
        tokio::select! {
            answer = ask_hop(&mut stream, &frame, WAIT) => answer.unwrap(),
            () = run(requester) => unreachable!("it runs for ever"),
        }
    };
    let taking = async {
        let mut stream = stream(target).await;
        let taken = async {
            let frame = read_hop(&mut stream, WAIT).await.unwrap();
            named = PeerId::from_bytes(&frame.peer).ok();
            answer_hop(&mut stream, HopCode::Ok).await.unwrap();
            std::future::pending::<()>().await;
        };
        tokio::select! {
            () = taken => {}
            () = run(target) => {}
        }
    };
    let code = tokio::select! {
        code = asking => code,
        () = taking => unreachable!("it waits for ever"),
    };
    (code, named)
}

#[tokio::test]
async fn a_node_is_a_target_for_as_long_as_its_reservation_lives() {
    let options = ["--member-forwarding", "true", "--relay-server", "true"];
    let (config, mut node, address) = listening(&options).await;
    let (mut requester, mut target) = (peer(&FAST_153), peer(&FAST_252));
    let to = while_serving(&mut node, proven(&mut requester, &address)).await;
    let (events, _reported) = mpsc::unbounded_channel();
    // The connection of the target as the node names it.
    let link = {
        let connecting = async {
            loop {
                let event = node.swarm.select_next_some().await;
                let made = match &event {
                    SwarmEvent::ConnectionEstablished { connection_id, .. } => Some(*connection_id),
                    _ => None,
                };
                node.on_swarm_event(event, &events);
                if let Some(connection) = made {
                    return connection;
                }
            }
        };
        target.dial(address.clone()).unwrap();
        let running = run(&mut target);
        tokio::select! {
            connection = connecting => connection,
            () = running => unreachable!("it runs for ever"),
        }
    };
    let is_node = async {
        loop {
            let event = target.select_next_some().await;
            if matches!(event, SwarmEvent::Behaviour(GateEvent::NodeVerified { .. })) {
                return;
            }
        }
    };
    while_serving(&mut node, is_node).await;
    assert!(matches!(node.class_of(link), Some(ConnectionClass::Node)));

    let unavailable = (HopCode::TargetUnavailable, None);
    let refused = while_serving(&mut node, ask((&mut requester, to), &mut target)).await;
    assert_eq!(refused, unavailable, "a target without a reservation");

    let limits = config.relay_limits().unwrap().expect("the relay is on");
    let prefixes = config.gate_limits().unwrap().prefixes;
    let (replaced, _closing) = tokio::sync::mpsc::unbounded_channel();
    let mut relay =
        RelayAdmission::new(limits, prefixes, replaced).showing(node.plane.forwarder().reserved());
    let id = *target.local_peer_id();
    let place = relay.admit_reservation(id, link, &address, false);
    assert!(place.is_some());
    let taken = while_serving(&mut node, ask((&mut requester, to), &mut target)).await;
    assert_eq!(taken, (HopCode::Ok, Some(*requester.local_peer_id())));

    drop(place);
    let refused = while_serving(&mut node, ask((&mut requester, to), &mut target)).await;
    assert_eq!(refused, unavailable, "a reservation that ended");
    assert_eq!(node.forwarding_counts().refused(), 0);
}

#[tokio::test]
async fn a_node_with_the_switch_off_says_so_and_counts_it() {
    let (_, mut node, address) = listening(&[]).await;
    let (mut requester, mut target) = (peer(&FAST_153), peer(&FAST_252));
    let to = while_serving(&mut node, proven(&mut requester, &address)).await;

    let refused = while_serving(&mut node, ask((&mut requester, to), &mut target)).await;

    assert_eq!(refused, (HopCode::ForwardingOff, None));
    assert_eq!(node.forwarding_counts().refused(), 1);
}

/// The reservations that the forwarder reads are those that the relay of the swarm gives
/// out.
#[tokio::test]
async fn the_forwarder_of_a_node_reads_the_reservations_of_its_relay() {
    for (relay, holders) in [("true", 2), ("false", 1)] {
        let options = ["pigeon-node", "--relay-server", relay];
        let mut config = Config::try_parse_from(options).unwrap();
        config.listen = vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()];
        let (keypair, own) = test_node_identity();
        let node = Node::with_registry(&config, &keypair, &own, &PortRegistry::new()).unwrap();
        assert_eq!(node.plane.forwarder().reserved().holders(), holders + 1);
    }
}
