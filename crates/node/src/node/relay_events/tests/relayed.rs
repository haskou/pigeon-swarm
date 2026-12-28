// SPDX-License-Identifier: AGPL-3.0-only
//! What a connection through a relay and the address of a reservation count for in the
//! swarm loop: nothing. A peer that was only reached through a relay is not connected, and
//! a node that only listens at a relay listens nowhere.

use libp2p::{
    Multiaddr, PeerId,
    core::{ConnectedPoint, Endpoint, transport::PortUse},
    identify,
};

use super::*;
use crate::{
    bootstrap::test_support::{envelope_of, info_of},
    node::{BehaviourEvent, NodeEvent},
    node_proof::GateEvent,
    peer_cache::test_builders::{Peer, peer},
};

/// The two ends of one node in a test, and what it told its owner.
pub(super) struct Loop {
    pub(super) node: Node,
    pub(super) events: mpsc::UnboundedSender<NodeEvent>,
    reported: mpsc::UnboundedReceiver<NodeEvent>,
    connections: usize,
}

impl Loop {
    pub(super) fn new() -> Self {
        Self::with(&[])
    }

    pub(super) fn with(options: &[&str]) -> Self {
        let common = ["pigeon-node", "--listen", "/ip4/127.0.0.1/tcp/0"];
        let config = Config::try_parse_from(common.iter().chain(options)).unwrap();
        let (keypair, own) = test_node_identity();
        let node = Node::with_registry(&config, &keypair, &own, &PortRegistry::new()).unwrap();
        let (events, reported) = mpsc::unbounded_channel();
        Self {
            node,
            events,
            reported,
            connections: 0,
        }
    }

    /// A connection to `peer` is up; `open` counts the ones that `peer` has with it.
    pub(super) fn opens(
        &mut self,
        peer: PeerId,
        endpoint: &ConnectedPoint,
        open: u32,
    ) -> ConnectionId {
        self.connections += 1;
        let connection_id = ConnectionId::new_unchecked(1_000 + self.connections);
        let event = SwarmEvent::ConnectionEstablished {
            peer_id: peer,
            connection_id,
            endpoint: endpoint.clone(),
            num_established: open.try_into().unwrap(),
            concurrent_dial_errors: None,
            established_in: std::time::Duration::ZERO,
        };
        self.node.on_swarm_event(event, &self.events);
        connection_id
    }

    /// `connection` is gone, and `left` others of the peer are open.
    fn closes(
        &mut self,
        peer: PeerId,
        connection_id: ConnectionId,
        endpoint: ConnectedPoint,
        left: u32,
    ) {
        let event = SwarmEvent::ConnectionClosed {
            peer_id: peer,
            connection_id,
            endpoint,
            num_established: left,
            cause: None,
        };
        self.node.on_swarm_event(event, &self.events);
    }

    fn reported(&mut self) -> Vec<NodeEvent> {
        std::iter::from_fn(|| self.reported.try_recv().ok()).collect()
    }

    fn connected(&self, peer: PeerId) -> bool {
        self.node.connected.contains(&peer)
    }
}

fn behind_a_relay() -> Multiaddr {
    format!("{PUBLIC}/p2p/{}/p2p-circuit", PeerId::random())
        .parse()
        .unwrap()
}

pub(super) fn came_in(local_addr: Multiaddr) -> ConnectedPoint {
    ConnectedPoint::Listener {
        local_addr,
        send_back_addr: "/ip4/198.51.100.7/tcp/4001".parse().unwrap(),
    }
}

pub(super) fn dialed(address: Multiaddr) -> ConnectedPoint {
    ConnectedPoint::Dialer {
        address,
        role_override: Endpoint::Dialer,
        port_use: PortUse::Reuse,
    }
}

#[tokio::test]
async fn a_peer_that_is_reached_only_through_a_relay_is_not_connected() {
    for point in [came_in(behind_a_relay()), dialed(behind_a_relay())] {
        let mut node = Loop::new();
        let peer = PeerId::random();

        let connection = node.opens(peer, &point, 1);
        assert!(!node.connected(peer), "{point:?}");
        node.closes(peer, connection, point, 0);

        assert_eq!(node.reported(), [], "neither its start nor its end");
    }
}

/// The swarm counts both kinds of connection of a peer in one number.
#[tokio::test]
async fn a_peer_is_connected_from_its_first_direct_connection_to_its_last() {
    let mut node = Loop::new();
    let peer = PeerId::random();
    let (relayed, direct) = (came_in(behind_a_relay()), came_in(PUBLIC.parse().unwrap()));
    let circuit = node.opens(peer, &relayed, 1);
    let connection = node.opens(peer, &direct, 2);
    assert_eq!(node.reported(), [NodeEvent::PeerConnected(peer)]);

    // The direct one ends while the relayed one lives.
    node.closes(peer, connection, direct, 1);
    assert!(!node.connected(peer));
    assert_eq!(node.reported(), [NodeEvent::PeerDisconnected(peer)]);

    node.closes(peer, circuit, relayed, 0);
    assert_eq!(node.reported(), []);
}

#[tokio::test]
async fn a_node_does_not_say_that_it_listens_at_the_address_of_a_reservation() {
    let mut node = Loop::with(&["--relay-server", "true"]);
    let own = node.node.local_peer_id();
    let address = behind_a_relay().with(libp2p::multiaddr::Protocol::P2p(own));
    let listener_id = ListenerId::next();
    let events = [
        SwarmEvent::NewListenAddr {
            listener_id,
            address: address.clone(),
        },
        SwarmEvent::ExpiredListenAddr {
            listener_id,
            address: address.clone(),
        },
        SwarmEvent::ListenerClosed {
            listener_id,
            addresses: vec![address],
            reason: Ok(()),
        },
    ];
    let capture = Capture::default();
    tracing::subscriber::with_default(subscriber(capture.clone(), Some("info")), || {
        for event in events {
            node.node.on_swarm_event(event, &node.events);
        }
    });

    assert_eq!(node.reported(), []);
    assert_eq!(capture.text(), "", "nothing that a peer can repeat");
}

/// A peer is authenticated when its proof and its signed record arrived. Only then does it
/// reach the peer cache and end a round of the bootstrap.
#[tokio::test]
async fn a_peer_that_proved_itself_through_a_relay_is_not_among_the_authenticated_ones() {
    let points = [
        (came_in(PUBLIC.parse().unwrap()), true),
        (came_in(behind_a_relay()), false),
        (dialed(behind_a_relay()), false),
    ];
    for (point, direct) in points {
        let mut node = Loop::new();
        let Peer { key, id } = peer();
        let connection_id = node.opens(id, &point, 1);
        node.reported();
        let info = info_of(&key, Some(envelope_of(&key)));
        let verified = GateEvent::NodeVerified {
            peer: id,
            connection: connection_id,
        };
        let identified = BehaviourEvent::Identify(identify::Event::Received {
            connection_id,
            peer_id: id,
            info,
        });
        for event in [verified, GateEvent::Inner(identified)] {
            let event = SwarmEvent::Behaviour(event);
            node.node.on_swarm_event(event, &node.events);
        }

        let expected: &[_] = if direct {
            &[NodeEvent::AuthenticatedPeers(1)]
        } else {
            &[]
        };
        assert_eq!(node.reported(), expected, "{point:?}");
    }
}

/// Another address than the one the node listens on, for example of a router.
#[tokio::test]
async fn a_node_with_a_named_address_tells_others_that_one_as_a_relay_or_not() {
    let named = "/ip4/203.0.114.9/tcp/4001";
    for relay_server in ["true", "false"] {
        let options = ["--relay-server", relay_server, "--public-address", named];
        let mut node = Loop::with(&options);
        listens_on(&mut node.node, PUBLIC);
        assert_eq!(offered(&node.node), [named], "relay: {relay_server}");
    }
}

/// A dial in the listener role is what a hole punch makes. Over a relay nobody makes one,
/// and the transports of QUIC and TCP are not asked for it.
#[tokio::test]
async fn a_dial_through_a_relay_in_the_listener_role_never_starts() {
    let mut node = Loop::new();
    let peer = PeerId::random();
    let dial = libp2p::swarm::dial_opts::DialOpts::peer_id(peer)
        .addresses(vec![
            behind_a_relay().with(libp2p::multiaddr::Protocol::P2p(peer)),
        ])
        .override_role()
        .build();

    assert!(node.node.swarm.dial(dial).is_err());

    let info = node.node.swarm.network_info();
    assert_eq!(info.connection_counters().num_pending_outgoing(), 0);
}
