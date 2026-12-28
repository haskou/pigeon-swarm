// SPDX-License-Identifier: AGPL-3.0-only
//! What the loop of the node tells hole punching: the addresses of its operator, and those
//! at which the nodes that it dialed see it.

use libp2p::{
    identify,
    swarm::{NetworkBehaviour as _, behaviour::ConnectionEstablished},
};

use super::{
    relayed::{Loop, came_in, dialed},
    *,
};
use crate::{
    bootstrap::test_support::{envelope_of, info_of},
    node::BehaviourEvent,
    node_proof::GateEvent,
    peer_cache::test_builders::{Peer, peer},
};

fn names(node: &Node) -> Vec<String> {
    let own = libp2p::multiaddr::Protocol::P2p(node.local_peer_id());
    let addresses = node.swarm.behaviour().inner().punch.names();
    let addresses = addresses.into_iter().map(|mut address| {
        if address.iter().last() == Some(own.clone()) {
            address.pop();
        }
        address.to_string()
    });
    addresses.collect()
}

#[tokio::test]
async fn a_node_names_the_address_that_its_operator_gave() {
    let named = "/ip4/198.51.99.9/tcp/4001";
    let node = Loop::with(&["--public-address", named]);
    assert_eq!(names(&node.node), [named]);
}

#[tokio::test]
async fn a_node_names_the_address_at_which_a_node_that_it_dialed_sees_it() {
    let there = "/ip4/8.8.0.1/tcp/4001".parse().unwrap();
    for (point, counts) in [
        (dialed(there), true),
        (came_in(PUBLIC.parse().unwrap()), false),
    ] {
        let mut node = Loop::new();
        let Peer { key, id } = peer();
        let connection_id = node.opens(id, &point, 1);
        // The swarm tells its behaviours, and there is no swarm behind this connection.
        let established = ConnectionEstablished {
            peer_id: id,
            connection_id,
            endpoint: &point,
            failed_addresses: &[],
            other_established: 0,
        };
        let punch = &mut node.node.swarm.behaviour_mut().inner_mut().punch;
        punch.on_swarm_event(libp2p::swarm::FromSwarm::ConnectionEstablished(established));

        let info = info_of(&key, Some(envelope_of(&key)));
        let seen_at = info.observed_addr.to_string();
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

        let expected: Vec<String> = counts.then_some(seen_at).into_iter().collect();
        assert_eq!(names(&node.node), expected, "{point:?}");
    }
}
