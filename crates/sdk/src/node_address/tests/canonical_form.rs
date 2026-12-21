// SPDX-License-Identifier: AGPL-3.0-only
//! One canonical form of a typed node: the host in lower case, the cap of a stored address and
//! the tell between a name and an IP address.

use libp2p_identity::PeerId;
use multiaddr::{Multiaddr, Protocol};

use super::super::{
    KnownNode, MAX_NODE_ADDRESS_BYTES, NodeAddressError, NodeEndpoint, ReachError, reach_node,
};
use super::{Probe, endpoint, fixed_peer_id};

/// The binary length of the stored address of `host` with the id `id` and port 1.
fn binary_length(host: &str, id: PeerId) -> usize {
    let address: Multiaddr = format!("/dns/{host}/tcp/1/p2p/{id}").parse().unwrap();
    address.len()
}

/// The longest host, in bytes, whose stored address with `id` is at most `cap` binary bytes.
fn longest_host_within(cap: usize, id: PeerId) -> usize {
    (1..=253)
        .rev()
        .find(|&length| binary_length(&"a".repeat(length), id) <= cap)
        .expect("a short host fits")
}

#[test]
fn the_cap_of_a_stored_address_is_the_one_of_the_contact_card_and_the_linking_code() {
    assert_eq!(
        MAX_NODE_ADDRESS_BYTES,
        crate::linking_code::MAX_ADDRESS_BYTES
    );
    assert_eq!(MAX_NODE_ADDRESS_BYTES, 255);
}

#[test]
fn letter_case_alone_never_gives_two_endpoints() {
    let mixed = endpoint("Node.EXAMPLE.org:2049");
    let lower = endpoint("node.example.org:2049");
    assert_eq!(mixed, lower);
    assert_eq!(mixed.host(), "node.example.org");
    assert_eq!(mixed.multiaddr(), lower.multiaddr());
    assert_eq!(mixed.to_string(), "node.example.org:2049");
}

#[tokio::test]
async fn a_node_reached_twice_with_other_letter_case_is_pinned_once() {
    let id = fixed_peer_id(3);
    let first = reach_node(&Probe::answering(id), &endpoint("Node.Example:2049"), None)
        .await
        .unwrap();
    let again = reach_node(
        &Probe::answering(id),
        &endpoint("NODE.example:2049"),
        Some(*first.known().peer_id()),
    )
    .await
    .unwrap();
    assert_eq!(first.known(), again.known());
    assert_eq!(first.known().address(), again.known().address());
    assert!(
        first
            .known()
            .address()
            .starts_with("/dns/node.example/tcp/2049/p2p/")
    );
}

#[test]
fn a_stored_address_with_a_capital_in_its_name_is_not_the_text_that_is_written() {
    let id = fixed_peer_id(3);
    let stored = format!("/dns/Node.Example/tcp/2049/p2p/{id}");
    assert_eq!(
        KnownNode::parse(&stored),
        Err(NodeAddressError::NotAStoredAddress)
    );
    let lower = format!("/dns/node.example/tcp/2049/p2p/{id}");
    assert!(KnownNode::parse(&lower).is_ok());
}

#[test]
fn a_stored_address_of_255_bytes_is_kept_and_one_of_256_bytes_is_refused() {
    let id = fixed_peer_id(3);
    // The host lengths whose address is exactly at the cap and one byte over it. A host of a
    // length that makes the address 255 bytes exists because a length byte of 128 or more
    // takes two bytes, so the sizes step by one around the cap.
    let fitting = longest_host_within(MAX_NODE_ADDRESS_BYTES, id);
    assert_eq!(
        binary_length(&"a".repeat(fitting), id),
        MAX_NODE_ADDRESS_BYTES,
        "the cap is reached exactly"
    );
    let at_cap = format!("/dns/{}/tcp/1/p2p/{id}", "a".repeat(fitting));
    assert!(KnownNode::parse(&at_cap).is_ok());
    let over = format!("/dns/{}/tcp/1/p2p/{id}", "a".repeat(fitting + 1));
    assert_eq!(binary_length(&"a".repeat(fitting + 1), id), 256);
    assert_eq!(
        KnownNode::parse(&over),
        Err(NodeAddressError::NotAStoredAddress)
    );
}

#[tokio::test]
async fn a_reached_node_whose_address_is_over_the_cap_is_refused_and_not_pinned() {
    let id = fixed_peer_id(3);
    let fitting = longest_host_within(MAX_NODE_ADDRESS_BYTES, id);
    let at_cap = format!("{}:1", "a".repeat(fitting));
    let over = format!("{}:1", "a".repeat(fitting + 1));

    let reached = reach_node(&Probe::answering(id), &endpoint(&at_cap), None).await;
    assert!(reached.is_ok());
    let error = reach_node(&Probe::answering(id), &endpoint(&over), None)
        .await
        .unwrap_err();
    assert_eq!(error, ReachError::Address(NodeAddressError::AddressTooLong));
    // A pinned id does not skip the cap: a node that answers with another id is not offered
    // for a pin either.
    let error = reach_node(
        &Probe::answering(id),
        &endpoint(&over),
        Some(fixed_peer_id(4)),
    )
    .await
    .unwrap_err();
    assert_eq!(error, ReachError::Address(NodeAddressError::AddressTooLong));
}

#[test]
fn a_host_is_a_name_unless_it_is_an_ipv4_address() {
    assert!(endpoint("node.example:1").is_name());
    assert!(endpoint("localhost:1").is_name());
    assert!(!endpoint("192.168.1.20:1").is_name());
    assert!(!endpoint("127.0.0.1:1").is_name());
}

#[test]
fn an_ipv6_literal_is_no_endpoint_so_no_host_is_an_ipv6_address() {
    for text in [
        "[::1]:2049",
        "::1:2049",
        "[2001:db8::7]:2049",
        "2001:db8::7:80",
    ] {
        assert!(NodeEndpoint::parse(text).is_err(), "{text}");
    }
}

#[test]
fn the_multiaddr_of_an_endpoint_has_the_head_that_is_name_tells() {
    for (text, is_name) in [("node.example:1", true), ("10.0.0.7:1", false)] {
        let node = endpoint(text);
        let address = node.multiaddr();
        let head = address.iter().next().unwrap();
        assert_eq!(matches!(head, Protocol::Dns(_)), node.is_name(), "{text}");
        assert_eq!(node.is_name(), is_name, "{text}");
    }
}

#[test]
fn a_host_that_ends_in_a_number_but_is_no_dotted_ipv4_address_is_refused() {
    // The system resolver reads each of these as an IPv4 address with no lookup, so each would
    // be a second spelling of one destination.
    for text in [
        "127.1:1",
        "010.0.0.1:1",
        "0x7f.0.0.1:1",
        "0X7F.0.0.1:1",
        "1.2.3:1",
        "0:1",
        "2130706433:1",
        "node.0x:1",
        "1.2.3.4.5:1",
    ] {
        assert_eq!(
            NodeEndpoint::parse(text),
            Err(NodeAddressError::NumericName),
            "{text}"
        );
    }
}

#[test]
fn a_host_with_a_number_inside_it_but_not_at_its_end_is_a_name() {
    for text in [
        "node1.example:1",
        "10.node.example:1",
        "0x7f.example:1",
        "a0x1:1",
        "node-0x1f:1",
    ] {
        assert!(endpoint(text).is_name(), "{text}");
    }
    // The dotted IPv4 address stays an address, in any of its plain spellings.
    assert!(!endpoint("127.0.0.1:1").is_name());
}
