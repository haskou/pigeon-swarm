// SPDX-License-Identifier: AGPL-3.0-only
//! The order of the fields: what the deny gate denies never reaches the count
//! of the connection limits.

use clap::Parser as _;
use libp2p::{
    Multiaddr, PeerId,
    core::{Endpoint, transport::PortUse},
    swarm::ConnectionId,
};

use super::*;
use crate::{config::Config, connection_gate::Refusal, identity::test_node_keypair};

const TCP: &str = "/ip4/192.0.2.1/tcp/50000";
const QUIC: &str = "/ip4/192.0.2.1/udp/50000/quic-v1";
const LOCAL: &str = "/ip4/192.0.2.9/tcp/4001";

fn bulk() -> BulkLimits {
    BulkLimits::for_node(16, 4).unwrap()
}

fn behaviour() -> PrivateBehaviour {
    let gate = Config::try_parse_from(["pigeon-node"])
        .unwrap()
        .gate_config()
        .unwrap();
    PrivateBehaviour::new(test_node_keypair().for_swarm().public(), gate, bulk())
}

fn peer() -> PeerId {
    test_node_keypair().for_swarm().public().to_peer_id()
}

fn address(text: &str) -> Multiaddr {
    text.parse().unwrap()
}

#[test]
fn a_denied_inbound_connection_takes_no_handshake_slot() {
    let mut behaviour = behaviour();
    let mut pending = |id, remote| {
        behaviour
            .handle_pending_inbound_connection(
                ConnectionId::new_unchecked(id),
                &address(LOCAL),
                &address(remote),
            )
            .is_ok()
    };
    assert!(!pending(1, QUIC));
    assert!(pending(2, TCP));
    assert_eq!(behaviour.deny.denials(), 1);
    assert_eq!(behaviour.limits.ledger().pending_incoming(), 1);
}

#[test]
fn a_denied_established_connection_takes_no_slot_in_either_direction() {
    let mut behaviour = behaviour();
    let id = ConnectionId::new_unchecked(1);
    assert!(
        behaviour
            .handle_established_inbound_connection(id, peer(), &address(LOCAL), &address(QUIC))
            .is_err()
    );
    assert!(
        behaviour
            .handle_established_outbound_connection(
                id,
                peer(),
                &address(QUIC),
                Endpoint::Dialer,
                PortUse::Reuse,
            )
            .is_err()
    );
    assert_eq!(behaviour.deny.denials(), 2);
    assert!(behaviour.limits.ledger().is_empty());
}

#[test]
fn the_private_behaviour_keeps_the_slots_of_its_listed_peers() {
    let peer = format!("0a=/ip4/192.0.2.1/tcp/4001/p2p/{}", peer());
    let config = Config::try_parse_from([
        "pigeon-node",
        "--private-network",
        "0a",
        "--private-peer",
        &peer,
    ])
    .unwrap();
    config.validate().unwrap();
    let network = config.private_networks().unwrap().remove(0);
    let gate = config.private_gate_config(&network).unwrap();
    let mut behaviour =
        PrivateBehaviour::new(test_node_keypair().for_swarm().public(), gate, bulk());
    let mut refusal = |id, remote: &str| {
        let id = ConnectionId::new_unchecked(id);
        let pending =
            behaviour.handle_pending_inbound_connection(id, &address(LOCAL), &address(remote));
        pending
            .err()
            .map(|denied| denied.downcast::<Refusal>().unwrap())
    };
    let stranger = |n: usize| format!("/ip4/198.51.100.{}/tcp/4001", 1 + n / 8);
    let held = (0..200)
        .find(|n| refusal(*n, &stranger(*n)).is_some())
        .unwrap();
    assert_eq!(refusal(300, TCP), None);
    assert_eq!(
        refusal(301, &stranger(held)),
        Some(Refusal::PendingIncoming)
    );
    assert_eq!(held, 126);
}
