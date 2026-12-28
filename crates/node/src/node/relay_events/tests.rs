// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of a node with the relay on: at which addresses it answers, what it says when
//! there is none, and the counter that it shares with the relay.

use clap::Parser as _;
use libp2p::{core::transport::ListenerId, swarm::SwarmEvent};
use tokio::sync::mpsc;

use super::*;
use crate::{
    config::Config,
    identity::test_node_identity,
    logging::{subscriber, test_support::Capture},
    port_registry::PortRegistry,
};

mod punch;
mod punch_place;
mod relayed;

const LOOPBACK: &str = "/ip4/127.0.0.1/tcp/4001";
const PUBLIC: &str = "/ip4/203.0.114.7/tcp/4001";

/// A node that was started with the relay on or off.
fn node(relay_server: bool) -> Node {
    let mut config =
        Config::try_parse_from(["pigeon-node", "--listen", "/ip4/127.0.0.1/tcp/0"]).unwrap();
    config.relay.relay_server = relay_server;
    let (keypair, own) = test_node_identity();
    Node::with_registry(&config, &keypair, &own, &PortRegistry::new()).unwrap()
}

fn listens_on(node: &mut Node, text: &str) {
    let (events, _reported) = mpsc::unbounded_channel();
    let event = SwarmEvent::NewListenAddr {
        listener_id: ListenerId::next(),
        address: text.parse().unwrap(),
    };
    node.on_swarm_event(event, &events);
}

/// The addresses at which the relay of `node` answers.
fn offered(node: &Node) -> Vec<String> {
    node.swarm
        .external_addresses()
        .map(ToString::to_string)
        .collect()
}

/// The lines about the relay that `work` writes to the log.
fn lines_about_the_relay(work: impl FnOnce()) -> usize {
    let capture = Capture::default();
    tracing::subscriber::with_default(subscriber(capture.clone(), Some("info")), work);
    capture
        .text()
        .lines()
        .filter(|line| line.contains("relay"))
        .count()
}

#[tokio::test]
async fn a_relay_that_nobody_can_reach_stays_off_and_says_so_in_one_line() {
    let mut node = node(true);

    let lines = lines_about_the_relay(|| {
        listens_on(&mut node, LOOPBACK);
        node.say_if_the_relay_stays_off();
        node.say_if_the_relay_stays_off();
    });

    assert_eq!((offered(&node), lines), (Vec::new(), 1));
}

#[tokio::test]
async fn a_relay_answers_at_its_public_address_for_as_long_as_it_listens_there() {
    let mut node = node(true);
    listens_on(&mut node, LOOPBACK);
    listens_on(&mut node, PUBLIC);
    assert_eq!(offered(&node), [PUBLIC]);

    let (events, _reported) = mpsc::unbounded_channel();
    let expired = SwarmEvent::ExpiredListenAddr {
        listener_id: ListenerId::next(),
        address: PUBLIC.parse().unwrap(),
    };
    node.on_swarm_event(expired, &events);
    assert_eq!(offered(&node), [""; 0]);

    listens_on(&mut node, PUBLIC);
    let closed = SwarmEvent::ListenerClosed {
        listener_id: ListenerId::next(),
        addresses: vec![PUBLIC.parse().unwrap()],
        reason: Ok(()),
    };
    node.on_swarm_event(closed, &events);
    assert_eq!(offered(&node), [""; 0]);
}

#[tokio::test]
async fn the_relay_of_a_node_adds_to_the_counter_that_the_status_reads() {
    // The node and the count here hold it, and the swarm for the connections of this node
    // through relays; the fourth holder is the relay in the swarm.
    assert_eq!(Arc::strong_count(&node(true).relayed_bytes()), 4);
    assert_eq!(Arc::strong_count(&node(false).relayed_bytes()), 3);
    let node = node(true);
    assert!(Arc::ptr_eq(&node.relayed_bytes(), &node.relayed_bytes()));
}
