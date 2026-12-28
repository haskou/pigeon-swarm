// SPDX-License-Identifier: AGPL-3.0-only
//! Two nodes that meet through a relay and dial each other at the same moment (networks
//! design section 4.3.5), in a network of routers in memory. [`meeting`] has two real
//! nodes. In the other modules one end is a peer by hand: [`asked`] stands for the node
//! that was asked, which opens the exchange, and [`asking`] for the node that asked.

mod asked;
mod asking;
mod meeting;

use libp2p::{Multiaddr, PeerId};

use crate::common::{
    punch_by_hand::End,
    punch_node::{PATIENCE, PunchNode},
};

/// Where the two nodes are, in networks that have nothing to do with each other.
const HERE: &str = "/ip4/203.0.114.7/tcp/61000";
const THERE: &str = "/ip4/198.51.99.7/tcp/62000";

/// Public addresses at which nobody is.
const NOBODY: [&str; 4] = [
    "/ip4/192.0.3.9/tcp/4001",
    "/ip4/193.0.4.9/tcp/4001",
    "/ip6/2620:fe::9/tcp/4001",
    "/ip6/2606:4700::9/tcp/4001",
];

fn parsed(addresses: &[&str]) -> Vec<Multiaddr> {
    addresses.iter().map(|text| text.parse().unwrap()).collect()
}

/// Lists that a node takes no address of, each with what is wrong with it. `inside` is an
/// address in the network of the node.
fn refused_lists(inside: &'static str) -> Vec<(&'static str, Vec<Multiaddr>)> {
    let two_and = |bad: &str| parsed(&[NOBODY[0], bad, NOBODY[2]]);
    let another = format!("{}/p2p/{}", NOBODY[1], PeerId::random());
    let five = [
        NOBODY[0],
        NOBODY[1],
        NOBODY[2],
        NOBODY[3],
        "/ip4/193.0.5.9/tcp/4001",
    ];
    vec![
        ("a fifth address", parsed(&five)),
        (
            "a third one of an IP version",
            parsed(&[NOBODY[0], NOBODY[1], "/ip4/193.0.5.9/tcp/4001"]),
        ),
        ("QUIC", two_and("/ip4/193.0.4.9/udp/4001/quic-v1")),
        ("the id of another node", two_and(&another)),
        ("a reserved port", two_and("/ip4/193.0.4.9/tcp/443")),
        ("a private address", two_and("/ip4/192.168.1.1/tcp/4001")),
        ("the network of the node", two_and(inside)),
        ("no address", Vec::new()),
    ]
}

/// Waits until the node dials or ends the relayed connection.
async fn dials_or_closes(node: &PunchNode, end: &mut End) {
    tokio::select! {
        () = node.dials(1) => {}
        _ = end.client.closed_within(PATIENCE) => {}
    }
}
