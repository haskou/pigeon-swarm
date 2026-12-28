// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of what a node does with its connections as one that others may not reach: whom it
//! would ask for a reservation, whom it dials, and what it says about its options.

use std::time::Duration;

use clap::Parser as _;
use libp2p::{
    core::{Endpoint, transport::PortUse},
    futures::StreamExt as _,
    identify,
    swarm::{DialError, NetworkBehaviour as _, SwarmEvent},
};
use tokio::sync::{mpsc, oneshot::error::TryRecvError};

use super::*;
use crate::{
    bootstrap::test_support::info_of,
    data_plane::PlaneWork,
    identity::test_node_identity,
    logging::{subscriber, test_support::Capture},
    node::BehaviourEvent,
    node_proof::GateEvent,
    objects::LinkWork,
    peer_cache::test_builders::{Peer, dialer, peer},
    port_registry::PortRegistry,
};

mod pause;

const PUBLIC: &str = "/ip4/203.0.114.7/tcp/4001";
const RELAY: &str = "/ip4/198.51.99.7/tcp/4001";

fn node(options: &[&str]) -> Node {
    let common = ["pigeon-node", "--listen", "/ip4/127.0.0.1/tcp/0"];
    let config = Config::try_parse_from(common.iter().chain(options)).unwrap();
    let (keypair, own) = test_node_identity();
    Node::with_registry(&config, &keypair, &own, &PortRegistry::new()).unwrap()
}

fn tell(node: &mut Node, event: SwarmEvent<GateEvent<BehaviourEvent>>) {
    let (events, _reported) = mpsc::unbounded_channel();
    node.on_swarm_event(event, &events);
}

const SECOND: Duration = Duration::from_secs(1);

/// The relay at the far end of [`dialed`], on this host: nothing answers there.
const LOCAL_RELAY: &str = "/ip4/127.0.0.1/tcp/1";

/// The bulk places of `connection`, as if its handler ran, for as long as this is kept.
fn places_on(node: &mut Node, connection: ConnectionId) -> impl Sized + use<> {
    let bulk = &mut node.swarm.behaviour_mut().inner_mut().bulk;
    let address = LOCAL_RELAY.parse().unwrap();
    let peer = PeerId::random();
    bulk.handle_established_outbound_connection(
        connection,
        peer,
        &address,
        Endpoint::Dialer,
        PortUse::Reuse,
    )
    .unwrap()
}

/// Whether the relay streams of this node hold none of the four places of `connection`.
fn all_places_are_free(node: &Node, connection: ConnectionId) -> bool {
    let bulk = &node.swarm.behaviour().inner().bulk;
    bulk.take_for_relay(connection, 4).is_some()
}

fn closes(node: &mut Node, connection_id: ConnectionId, peer_id: PeerId) {
    let event = SwarmEvent::ConnectionClosed {
        peer_id,
        connection_id,
        endpoint: dialer(LOCAL_RELAY.parse().unwrap()),
        num_established: 0,
        cause: None,
    };
    tell(node, event);
}

/// The node dialed `peer`, and the connection is up.
fn dialed(node: &mut Node, peer: PeerId) -> ConnectionId {
    dialed_at(node, peer, RELAY)
}

fn dialed_at(node: &mut Node, peer: PeerId, address: &str) -> ConnectionId {
    let connection_id = ConnectionId::new_unchecked(1_000);
    let event = SwarmEvent::ConnectionEstablished {
        peer_id: peer,
        connection_id,
        endpoint: dialer(address.parse().unwrap()),
        num_established: 1.try_into().unwrap(),
        concurrent_dial_errors: None,
        established_in: Duration::ZERO,
    };
    tell(node, event);
    connection_id
}

/// Whether the node wants a reservation and has somebody to ask.
fn would_ask(node: &mut Node) -> bool {
    let mut chosen = false;
    node.guest.reservations.ask(Instant::now(), |_| {
        chosen = true;
        None
    });
    chosen
}

fn pending_dials(node: &Node) -> u32 {
    node.swarm
        .network_info()
        .connection_counters()
        .num_pending_outgoing()
}

/// The warnings that a node with `options` writes at its start.
fn warnings(options: &[&str]) -> Vec<String> {
    let capture = Capture::default();
    tracing::subscriber::with_default(subscriber(capture.clone(), Some("warn")), || {
        drop(node(options));
    });
    capture.text().lines().map(ToOwned::to_owned).collect()
}

fn behind(relay: PeerId, peer: PeerId) -> String {
    format!("{RELAY}/p2p/{relay}/p2p-circuit/p2p/{peer}")
}

/// The address at another relay would turn the relay of this node on.
#[tokio::test]
async fn a_node_that_runs_a_relay_or_has_a_named_address_asks_no_relay() {
    let options: [(&[&str], bool); 5] = [
        (&[], true),
        (&["--relay-server", "true"], false),
        (&["--public-address", PUBLIC], false),
        (&["--relays", "0"], false),
        (&["--max-streams-per-connection", "2"], false),
    ];
    for (options, expected) in options {
        let mut node = node(options);
        let connection = dialed(&mut node, PeerId::random());
        assert!(!would_ask(&mut node), "the peer has not said what it is");
        node.guest.reservations.offers_relay(connection);
        assert_eq!(would_ask(&mut node), expected, "{options:?}");
    }
}

#[tokio::test]
async fn a_node_asks_a_relay_only_while_it_has_no_address_that_others_reach() {
    let mut node = node(&[]);
    let connection = dialed(&mut node, PeerId::random());
    node.guest.reservations.offers_relay(connection);
    let address: Multiaddr = PUBLIC.parse().unwrap();
    let listener_id = ListenerId::next();

    let listens = SwarmEvent::NewListenAddr {
        listener_id,
        address: address.clone(),
    };
    tell(&mut node, listens);
    assert!(!would_ask(&mut node));

    let expired = SwarmEvent::ExpiredListenAddr {
        listener_id,
        address,
    };
    tell(&mut node, expired);
    assert!(would_ask(&mut node));
}

#[tokio::test]
async fn a_peer_that_did_not_prove_itself_as_a_node_is_no_relay_whatever_it_says() {
    let mut node = node(&[]);
    let Peer { key, id } = peer();
    let connection_id = dialed(&mut node, id);
    let mut info = info_of(&key, None);
    info.protocols = vec![HOP_PROTOCOL_NAME];
    let identified = BehaviourEvent::Identify(identify::Event::Received {
        connection_id,
        peer_id: id,
        info,
    });

    tell(
        &mut node,
        SwarmEvent::Behaviour(GateEvent::Inner(identified)),
    );

    assert!(!would_ask(&mut node));
}

/// A circuit needs a bulk place on the connection to its relay, so that one comes first.
#[tokio::test]
async fn a_peer_behind_a_relay_is_not_dialed_before_the_relay_is_connected() {
    let (relay, peer) = (PeerId::random(), PeerId::random());
    let mut node = node(&["--peer", &behind(relay, peer)]);

    node.dial_missing_peers();
    assert_eq!(pending_dials(&node), 0);
    node.dial_circuits();
    assert_eq!(node.swarm.behaviour().inner().gate.relayed().held(), 0);
    assert_eq!(pending_dials(&node), 1, "the relay");
    node.dial_circuits();
    assert_eq!(pending_dials(&node), 1, "once");
}

/// The relay library would ask for it on another connection.
#[tokio::test]
async fn a_reservation_whose_connection_ended_gives_its_places_back_and_its_listener_ends() {
    let mut node = node(&[]);
    let relay = PeerId::random();
    let connection = dialed_at(&mut node, relay, LOCAL_RELAY);
    let _handler = places_on(&mut node, connection);
    node.guest.reservations.offers_relay(connection);
    node.ask_a_relay();
    assert_eq!(node.guest.reservations.held(), 1);
    assert!(!all_places_are_free(&node, connection));

    closes(&mut node, connection, relay);

    assert_eq!(node.guest.reservations.held(), 0);
    assert!(all_places_are_free(&node, connection));
    let ended = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match node.swarm.select_next_some().await {
                SwarmEvent::ListenerClosed { reason, .. } => return reason,
                SwarmEvent::Dialing { .. } => panic!("the relay is dialed"),
                _ => {}
            }
        }
    });
    assert!(ended.await.expect("the listener ends in time").is_ok());
    let dials = tokio::time::timeout(Duration::from_millis(300), async {
        while !matches!(
            node.swarm.select_next_some().await,
            SwarmEvent::Dialing { .. }
        ) {}
    });
    assert!(dials.await.is_err(), "the relay is dialed for nobody");
}

#[tokio::test]
async fn a_circuit_gives_its_place_back_at_its_end_or_a_minute_after_its_dial_failed() {
    let (relay, peer) = (PeerId::random(), PeerId::random());
    for refused in [true, false] {
        let mut node = node(&["--peer", &behind(relay, peer)]);
        let connection = ConnectionId::new_unchecked(1_000);
        let _handler = places_on(&mut node, connection);
        let bulk = &node.swarm.behaviour().inner().bulk;
        let due = node.guest.circuits.due(
            Instant::now(),
            |_| false,
            |_| Way::Place(bulk.take_for_relay(connection, 1).unwrap()),
        );
        let [CircuitDial::Circuit(dial)] = due.as_slice() else {
            panic!("one circuit is due");
        };
        assert!(!all_places_are_free(&node, connection));

        let before = Instant::now();
        if refused {
            let failed = SwarmEvent::OutgoingConnectionError {
                connection_id: dial.connection(),
                peer_id: Some(peer),
                error: DialError::Aborted,
            };
            tell(&mut node, failed);
        } else {
            closes(&mut node, dial.connection(), peer);
        }

        assert_eq!(all_places_are_free(&node, connection), !refused);
        let after = Instant::now();
        for (then, free) in [
            (before + 59 * SECOND, !refused),
            (after + 60 * SECOND, true),
        ] {
            node.guest.circuits.due(then, |_| false, |_| Way::NoPlace);
            assert_eq!(all_places_are_free(&node, connection), free, "{refused}");
        }
    }
}

/// It is connected, but nothing says yet that a node runs there.
#[tokio::test]
async fn a_relay_that_did_not_prove_itself_yet_carries_no_circuit() {
    let (relay, peer) = (PeerId::random(), PeerId::random());
    let mut node = node(&["--peer", &behind(relay, peer)]);
    dialed(&mut node, relay);

    node.dial_circuits();

    assert_eq!(pending_dials(&node), 0);
}

#[tokio::test]
async fn a_node_says_once_which_of_its_options_name_a_relay_that_it_does_not_use() {
    let whole = behind(PeerId::random(), PeerId::random());
    let nameless = format!("{RELAY}/p2p-circuit/p2p/{}", PeerId::random());
    let cap = "--max-streams-per-connection";
    let cases: [(&[&str], &str); 8] = [
        (&[], ""),
        (&["--peer", &whole], ""),
        (&["--peer", &nameless], "never dialed"),
        (&[cap, "3"], ""),
        (&[cap, "2"], "uses no relay"),
        (&[cap, "2", "--relays", "0"], ""),
        (&[cap, "2", "--public-address", PUBLIC], ""),
        (
            &[cap, "2", "--relays", "0", "--peer", &whole],
            "uses no relay",
        ),
    ];
    for (options, expected) in cases {
        let lines = warnings(options);
        if expected.is_empty() {
            assert_eq!(lines, [""; 0], "{options:?}");
        } else {
            assert_eq!(lines.len(), 1, "{options:?}: {lines:?}");
            assert!(lines[0].contains(expected), "{lines:?}");
        }
    }
}

/// The connection to the relay stays when its reservation ends, and it could still deliver a
/// path there. Only a relay that holds a reservation of this node may.
#[tokio::test]
async fn the_connection_of_a_reservation_is_a_link_until_either_ends() {
    let mut node = node(&[]);
    let connection = ConnectionId::new_unchecked(1_000_000);
    let relay = PeerId::random();
    let point = dialer(RELAY.parse().unwrap());
    let told = |listener_id| SwarmEvent::NewListenAddr {
        listener_id,
        address: format!("{RELAY}/p2p/{relay}/p2p-circuit").parse().unwrap(),
    };
    let ended = |listener_id| SwarmEvent::ListenerClosed {
        listener_id,
        addresses: Vec::new(),
        reason: Ok(()),
    };
    for closes_first in [false, true] {
        let (listener, other) = (ListenerId::next(), ListenerId::next());
        let reservations = &mut node.guest.reservations;
        reservations.opened(connection, relay, &point);
        reservations.listening(connection, listener);
        tell(&mut node, told(other));
        assert_eq!(
            node.plane.target().links().count(),
            0,
            "asked for, not held"
        );
        tell(&mut node, told(listener));
        // A renewal tells the address again.
        tell(&mut node, told(listener));
        assert_eq!(
            node.plane.target().links().collect::<Vec<_>>(),
            [connection]
        );
        tell(&mut node, ended(other));
        assert_eq!(
            node.plane.target().links().count(),
            1,
            "a listener of the node"
        );

        if closes_first {
            closes(&mut node, connection, relay);
        } else {
            tell(&mut node, ended(listener));
        }

        assert_eq!(node.plane.target().links().count(), 0, "{closes_first}");
    }
}

/// A pull waits for the end of its round. A round that does not start ends at once, and one that
/// runs already ends by itself.
#[tokio::test]
async fn a_pull_is_told_at_once_that_its_round_does_not_start() {
    let (relay, peer) = (PeerId::random(), PeerId::random());
    let circuit = behind(relay, peer);
    for (is_running, expected) in [(false, TryRecvError::Closed), (true, TryRecvError::Empty)] {
        let mut node = node(&["--peer", &circuit]);
        let connection = ConnectionId::new_unchecked(1_000);
        let _handler = places_on(&mut node, connection);
        if is_running {
            let bulk = &node.swarm.behaviour().inner().bulk;
            let due = node.guest.circuits.due(
                Instant::now(),
                |_| false,
                |_| Way::Place(bulk.take_for_relay(connection, 1).unwrap()),
            );
            assert_eq!(due.len(), 1);
        }
        let mut met = node.plane.pulls().waiting(peer);

        node.work_for_the_plane(PlaneWork::Pull(LinkWork::Meet(Meeting {
            peer,
            circuit: circuit.parse().unwrap(),
        })));

        assert_eq!(met.try_recv().err(), Some(expected), "{is_running}");
    }
}
