// SPDX-License-Identifier: AGPL-3.0-only
//! When a connection counts as authenticated: the handshake, the node proof
//! and the signed record of the same peer, in any order, once.

use libp2p::{
    Multiaddr, PeerId,
    core::{ConnectedPoint, Endpoint, PeerRecord, transport::PortUse},
    identity::Keypair,
    multiaddr::Protocol,
    swarm::ConnectionId,
};

use super::Connections;
use crate::identity::test_keypair;

fn connection(n: usize) -> ConnectionId {
    ConnectionId::new_unchecked(n)
}

fn tcp() -> Multiaddr {
    "/ip4/203.0.114.7/tcp/4001".parse().unwrap()
}

fn dialer(pinned: Option<PeerId>) -> ConnectedPoint {
    let address = pinned.map_or_else(tcp, |peer| tcp().with(Protocol::P2p(peer)));
    ConnectedPoint::Dialer {
        address,
        role_override: Endpoint::Dialer,
        port_use: PortUse::Reuse,
    }
}

fn listener() -> ConnectedPoint {
    ConnectedPoint::Listener {
        local_addr: tcp(),
        send_back_addr: tcp(),
    }
}

fn record_of(key: &Keypair) -> PeerRecord {
    PeerRecord::new(key, vec![]).unwrap()
}

fn peer_of(key: &Keypair) -> PeerId {
    key.public().to_peer_id()
}

#[test]
fn the_proof_and_the_record_in_either_order_authenticate_a_connection_once() {
    let key = test_keypair();
    let peer = peer_of(&key);
    for proof_first in [true, false] {
        let mut connections = Connections::default();
        connections.opened(connection(1), peer, dialer(Some(peer)));

        let (first, second) = if proof_first {
            (
                connections.node_verified(connection(1)),
                connections.identified(connection(1), record_of(&key)),
            )
        } else {
            (
                connections.identified(connection(1), record_of(&key)),
                connections.node_verified(connection(1)),
            )
        };

        assert!(first.is_none(), "one fact is not enough ({proof_first})");
        let ready = second.unwrap();
        assert_eq!((ready.connection, ready.peer), (connection(1), peer));
        assert_eq!(connections.authenticated_peers(), 1);
        assert!(connections.node_verified(connection(1)).is_none());
        assert!(
            connections
                .identified(connection(1), record_of(&key))
                .is_none()
        );
    }
}

#[test]
fn a_proof_without_a_record_and_a_record_without_a_proof_count_nobody() {
    let key = test_keypair();
    let peer = peer_of(&key);
    let mut connections = Connections::default();
    connections.opened(connection(1), peer, listener());
    connections.opened(connection(2), peer, listener());

    assert!(connections.node_verified(connection(1)).is_none());
    assert!(
        connections
            .identified(connection(2), record_of(&key))
            .is_none()
    );

    assert_eq!(connections.authenticated_peers(), 0);
}

#[test]
fn a_fact_about_a_connection_that_is_not_open_is_ignored() {
    let key = test_keypair();
    let mut connections = Connections::default();

    assert!(connections.node_verified(connection(7)).is_none());
    assert!(
        connections
            .identified(connection(7), record_of(&key))
            .is_none()
    );
    assert_eq!(connections.authenticated_peers(), 0);
}

#[test]
fn a_dial_pinned_to_another_peer_than_the_one_that_answered_is_never_counted() {
    let pinned = peer_of(&test_keypair());
    let answered = test_keypair();
    let mut connections = Connections::default();
    connections.opened(connection(1), peer_of(&answered), dialer(Some(pinned)));

    assert!(connections.node_verified(connection(1)).is_none());
    assert!(
        connections
            .identified(connection(1), record_of(&answered))
            .is_none()
    );

    assert_eq!(connections.authenticated_peers(), 0);
}

#[test]
fn a_dial_pinned_to_the_peer_that_answered_and_an_inbound_connection_are_counted() {
    let key = test_keypair();
    let peer = peer_of(&key);
    let mut connections = Connections::default();
    connections.opened(connection(1), peer, dialer(Some(peer)));
    connections.opened(connection(2), peer, listener());

    for n in [1, 2] {
        connections.node_verified(connection(n));
        assert!(
            connections
                .identified(connection(n), record_of(&key))
                .is_some(),
            "connection {n}"
        );
    }
}

#[test]
fn a_peer_with_two_authenticated_connections_counts_once_until_both_close() {
    let key = test_keypair();
    let peer = peer_of(&key);
    let mut connections = Connections::default();
    for n in [1, 2] {
        connections.opened(connection(n), peer, listener());
        connections.node_verified(connection(n));
        connections.identified(connection(n), record_of(&key));
    }
    assert_eq!(connections.authenticated_peers(), 1);

    connections.closed(connection(1));
    assert_eq!(connections.authenticated_peers(), 1);
    connections.closed(connection(2));
    assert_eq!(connections.authenticated_peers(), 0);
    assert!(!connections.holds(peer));
}

#[test]
fn two_peers_count_twice_and_a_connection_is_held_before_it_authenticates() {
    let (first, second) = (test_keypair(), test_keypair());
    let mut connections = Connections::default();
    connections.opened(connection(1), peer_of(&first), listener());
    assert!(connections.holds(peer_of(&first)));
    assert!(!connections.holds(peer_of(&second)));
    connections.opened(connection(2), peer_of(&second), listener());
    for (n, key) in [(1, &first), (2, &second)] {
        connections.node_verified(connection(n));
        connections.identified(connection(n), record_of(key));
    }

    assert_eq!(connections.authenticated_peers(), 2);
}

#[test]
fn only_a_connection_the_node_dialled_counts_as_dialled() {
    let (inbound, outbound) = (test_keypair(), test_keypair());
    let mut connections = Connections::default();
    connections.opened(connection(1), peer_of(&inbound), listener());
    connections.opened(
        connection(2),
        peer_of(&outbound),
        dialer(Some(peer_of(&outbound))),
    );
    assert!(!connections.holds_any_dialed());

    for (n, key) in [(1, &inbound), (2, &outbound)] {
        connections.node_verified(connection(n));
        connections.identified(connection(n), record_of(key));
    }

    assert!(!connections.holds_dialed(peer_of(&inbound)));
    assert!(connections.holds_dialed(peer_of(&outbound)));
    assert!(connections.holds_any_dialed());
    connections.closed(connection(2));
    assert!(!connections.holds_any_dialed());
}
