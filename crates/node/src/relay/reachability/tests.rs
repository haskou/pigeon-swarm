// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of what makes a node one that others can reach.

use super::*;

fn listening_on(address: &str) -> Reachability {
    let mut node = Reachability::new(false);
    node.add(&address.parse().unwrap());
    node
}

#[test]
fn only_a_public_ipv4_address_makes_a_listening_node_one_that_others_reach() {
    for (address, expected) in [
        ("/ip4/203.0.114.7/tcp/4001", true),
        ("/ip4/203.0.114.7/udp/4001/quic-v1", true),
        ("/ip6/2a01:db8::7/tcp/4001", false),
        ("/ip4/127.0.0.1/tcp/4001", false),
        ("/ip4/10.0.0.7/tcp/4001", false),
        ("/ip4/192.168.1.7/tcp/4001", false),
        ("/ip4/100.64.0.7/tcp/4001", false),
        (
            "/ip4/203.0.114.7/tcp/4001/p2p/QmaCpDMGvV2BGHeYERUEnRQAwe3N8SzbUtfsmvsqQLuvuJ/p2p-circuit",
            false,
        ),
    ] {
        assert_eq!(listening_on(address).reachable(), expected, "{address}");
    }
}

#[test]
fn a_node_is_reached_for_as_long_as_one_public_address_listens() {
    let mut node = listening_on("/ip4/203.0.114.7/tcp/4001");
    let second = "/ip4/203.0.114.8/tcp/4001".parse().unwrap();
    node.add(&second);
    node.remove(&"/ip4/203.0.114.7/tcp/4001".parse().unwrap());
    assert!(node.reachable());

    node.remove(&second);

    assert!(!node.reachable());
}

#[test]
fn a_node_with_a_named_address_is_reached_whatever_it_listens_on() {
    let mut node = Reachability::new(true);
    assert!(node.reachable());

    node.add(&"/ip4/10.0.0.7/tcp/4001".parse().unwrap());

    assert!(node.reachable());
}
