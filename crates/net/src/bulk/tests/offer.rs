// SPDX-License-Identifier: AGPL-3.0-only
//! A protocol that is offered after the behaviour was made.

use libp2p::{
    Multiaddr, PeerId, StreamProtocol,
    core::upgrade::UpgradeInfo as _,
    multiaddr::Protocol,
    swarm::{ConnectionHandler as _, ConnectionId, NetworkBehaviour as _},
};

use super::{super::BulkBehaviour, OTHER_PROTOCOL, PROTOCOL, limits};

/// What `behaviour` offers on a new connection from `remote` that came in at `local`.
fn offered(
    behaviour: &mut BulkBehaviour,
    local: &Multiaddr,
    remote: &Multiaddr,
) -> Vec<StreamProtocol> {
    let connection = ConnectionId::new_unchecked(1);
    behaviour
        .handle_established_inbound_connection(connection, PeerId::random(), local, remote)
        .expect("a handler for every connection")
        .listen_protocol()
        .upgrade()
        .protocol_info()
        .collect()
}

#[tokio::test(start_paused = true)]
async fn a_protocol_is_offered_beside_the_others_and_never_over_a_relay() {
    let mut behaviour = BulkBehaviour::new(vec![PROTOCOL], limits(4, 512, 4));
    let direct: Multiaddr = "/ip4/192.0.2.1/tcp/4001".parse().unwrap();
    assert_eq!(offered(&mut behaviour, &direct, &direct), [PROTOCOL]);

    behaviour.offer(OTHER_PROTOCOL);

    let both = [PROTOCOL, OTHER_PROTOCOL];
    assert_eq!(offered(&mut behaviour, &direct, &direct), both);
    let circuit = direct
        .with(Protocol::P2p(PeerId::random()))
        .with(Protocol::P2pCircuit);
    let through = Multiaddr::empty().with(Protocol::P2p(PeerId::random()));
    let over_a_relay = offered(&mut behaviour, &circuit, &through);
    assert!(over_a_relay.is_empty(), "offered {over_a_relay:?}");
}
