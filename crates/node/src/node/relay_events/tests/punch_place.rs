// SPDX-License-Identifier: AGPL-3.0-only
//! Whether a hole punch starts when the peer of a relayed connection proved itself: the loop
//! asks the connection gate for a place first. The gate and hole punching are asked as the
//! swarm asks them, with no socket behind.

use std::task::{Context, Poll};

use libp2p::{
    Multiaddr, PeerId,
    core::{ConnectedPoint, Endpoint, transport::PortUse},
    futures::task::noop_waker_ref,
    swarm::{ConnectionId, NetworkBehaviour as _, ToSwarm},
};

use super::{
    relayed::{Loop, came_in, dialed},
    *,
};
use crate::{node_proof::GateEvent, peer_cache::test_builders::tcp_address};

/// The address of a peer at a relay.
fn at_a_relay() -> Multiaddr {
    format!("{PUBLIC}/p2p/{}/p2p-circuit", PeerId::random())
        .parse()
        .unwrap()
}

/// Takes places of incoming connections until none is left for a stranger.
fn fill(node: &mut Node) {
    let gate = &mut node.swarm.behaviour_mut().inner_mut().gate;
    for number in 0..=u8::MAX {
        if gate.ledger().check_incoming_total(None).is_err() {
            return;
        }
        let address = tcp_address([8, number, 0, 1]);
        gate.handle_established_outbound_connection(
            ConnectionId::new_unchecked(2_000 + usize::from(number)),
            PeerId::random(),
            &address,
            Endpoint::Listener,
            PortUse::New,
        )
        .unwrap();
    }
    panic!("the gate has more places than expected");
}

/// A relayed connection opens at `point` and its peer proves itself. Whether the punch
/// starts; otherwise the connection is closed.
fn starts(node: &mut Loop, point: &ConnectedPoint) -> bool {
    let peer = PeerId::random();
    let connection = ConnectionId::new_unchecked(3_000);
    let punch = &mut node.node.swarm.behaviour_mut().inner_mut().punch;
    let _handler = match point {
        ConnectedPoint::Listener {
            local_addr,
            send_back_addr,
        } => punch.handle_established_inbound_connection(
            connection,
            peer,
            local_addr,
            send_back_addr,
        ),
        ConnectedPoint::Dialer {
            address,
            role_override,
            port_use,
        } => punch.handle_established_outbound_connection(
            connection,
            peer,
            address,
            *role_override,
            *port_use,
        ),
    }
    .unwrap();

    let verified = SwarmEvent::Behaviour(GateEvent::NodeVerified { peer, connection });
    node.node.on_swarm_event(verified, &node.events);

    let punch = &mut node.node.swarm.behaviour_mut().inner_mut().punch;
    match punch.poll(&mut Context::from_waker(noop_waker_ref())) {
        Poll::Ready(ToSwarm::NotifyHandler { .. }) => true,
        Poll::Ready(ToSwarm::CloseConnection { .. }) => false,
        other => panic!("neither a start nor an end: {other:?}"),
    }
}

#[tokio::test]
async fn a_node_that_was_asked_starts_a_punch_only_with_a_place_for_the_connection() {
    let asked = came_in(at_a_relay());
    for (is_full, expected) in [(false, true), (true, false)] {
        let mut node = Loop::with(&["--public-address", PUBLIC]);
        if is_full {
            fill(&mut node.node);
        }
        assert_eq!(starts(&mut node, &asked), expected, "full: {is_full}");
    }
}

/// The direct connection is an incoming one at the other end only: here it is a dial like
/// those that this node chooses to make.
#[tokio::test]
async fn a_node_that_asked_goes_on_without_a_place() {
    let asks = dialed(at_a_relay());
    let mut node = Loop::with(&["--public-address", PUBLIC]);
    fill(&mut node.node);
    assert!(starts(&mut node, &asks));
}
