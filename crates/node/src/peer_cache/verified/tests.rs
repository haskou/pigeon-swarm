// SPDX-License-Identifier: AGPL-3.0-only
//! The addresses of a verified success: a record address pinned to another
//! peer never joins, one pinned to the peer joins once.

use libp2p::{
    Multiaddr, PeerId,
    core::{ConnectedPoint, Endpoint, PeerRecord, transport::PortUse},
    multiaddr::Protocol,
};
use pigeon_net::dial_filter::DialPolicy;

use super::VerifiedOutbound;
use crate::{
    connection_gate::punched,
    identity::test_keypair,
    node_proof::ConnectionClass,
    peer_cache::{address::dialable, test_builders::dialer},
};

fn address(host: u8, peer: PeerId) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::Ip4([40, 1, 0, host].into()))
        .with(Protocol::Tcp(4001))
        .with(Protocol::P2p(peer))
}

#[test]
fn an_address_pinned_to_another_peer_is_not_dialable() {
    let (peer, other) = (
        test_keypair().public().to_peer_id(),
        test_keypair().public().to_peer_id(),
    );
    assert_eq!(dialable(&address(1, other), peer, DialPolicy::Public), None);
    assert_eq!(
        dialable(&address(1, peer), peer, DialPolicy::Public),
        Some(address(1, peer))
    );
}

#[test]
fn record_addresses_pinned_elsewhere_are_dropped_and_repeats_join_once() {
    let keypair = test_keypair();
    let peer = keypair.public().to_peer_id();
    let other = test_keypair().public().to_peer_id();
    let listed = vec![
        address(2, other),
        address(1, peer),
        address(3, peer),
        address(3, peer),
    ];
    let point = ConnectedPoint::Dialer {
        address: address(1, peer),
        role_override: Endpoint::Dialer,
        port_use: PortUse::Reuse,
    };
    let success = VerifiedOutbound::new(
        &point,
        peer,
        ConnectionClass::Node,
        &PeerRecord::new(&keypair, listed).unwrap(),
        DialPolicy::Public,
    )
    .unwrap();
    assert_eq!(success.addresses, vec![address(1, peer), address(3, peer)]);
}

#[test]
fn a_connection_that_the_peer_made_this_node_open_proves_no_dial() {
    let keypair = test_keypair();
    let peer = keypair.public().to_peer_id();
    let record = PeerRecord::new(&keypair, vec![]).unwrap();
    let is_success = |point: &ConnectedPoint| {
        VerifiedOutbound::new(
            point,
            peer,
            ConnectionClass::Node,
            &record,
            DialPolicy::Public,
        )
        .is_some()
    };

    assert!(is_success(&dialer(address(1, peer))), "an own dial");
    assert!(!is_success(&punched(address(1, peer))));
}
