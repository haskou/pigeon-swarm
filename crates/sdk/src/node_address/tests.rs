// SPDX-License-Identifier: AGPL-3.0-only
//! The grammar of a typed node, the destination rule, the stored form and the first-use rule.
//! The grammar and the destination rule have their case tables here, at their home layer; the
//! adapter and the real-node tests only wire them.

use std::net::IpAddr;

use libp2p_identity::PeerId;
use multiaddr::Multiaddr;
use pigeon_crypto::clock::MaybeSend;

use crate::{
    error::TransportError,
    port::{NodeProbe, ProbedNode},
    test_network::fixed_peer_id,
};

use super::{
    DestinationRefused, KnownNode, NodeAddressError, NodeEndpoint, ReachError, check_destination,
    known::last_characters, reach_node,
};

mod canonical_form;
mod connect_failures;

fn endpoint(text: &str) -> NodeEndpoint {
    NodeEndpoint::parse(text).unwrap()
}

fn refused(text: &str) -> NodeAddressError {
    NodeEndpoint::parse(text).unwrap_err()
}

// ---- the grammar: accepted forms ----

#[test]
fn a_plain_name_and_port_is_accepted() {
    let node = endpoint("mynode.example.org:2049");
    assert_eq!(node.host(), "mynode.example.org");
    assert_eq!(node.port(), 2049);
}

#[test]
fn a_name_of_letters_digits_hyphens_and_dots_is_accepted_in_any_case_and_kept_in_lower_case() {
    assert_eq!(
        endpoint("My-Node-2.Example.ORG:80").host(),
        "my-node-2.example.org"
    );
}

#[test]
fn a_single_label_name_is_accepted() {
    assert_eq!(endpoint("localhost:4001").host(), "localhost");
}

#[test]
fn a_name_of_253_characters_is_accepted() {
    let name = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(name.len(), 253);
    assert_eq!(endpoint(&format!("{name}:1")).host(), name);
}

#[test]
fn the_lowest_and_the_highest_port_are_accepted() {
    assert_eq!(endpoint("node.example:1").port(), 1);
    assert_eq!(endpoint("node.example:65535").port(), 65535);
}

#[test]
fn an_ipv4_literal_is_kept_as_an_address_and_not_as_a_name() {
    let node = endpoint("192.168.1.20:2049");
    assert_eq!(node.multiaddr().to_string(), "/ip4/192.168.1.20/tcp/2049");
    assert_eq!(node.to_string(), "192.168.1.20:2049");
}

#[test]
fn a_name_is_written_as_a_dns_multiaddr() {
    assert_eq!(
        endpoint("mynode.example.org:2049").multiaddr().to_string(),
        "/dns/mynode.example.org/tcp/2049"
    );
}

// ---- the grammar: each refusal ----

#[test]
fn a_name_without_a_port_is_refused() {
    assert_eq!(refused("mynode.example.org"), NodeAddressError::MissingPort);
}

#[test]
fn a_name_with_an_empty_port_is_refused() {
    assert_eq!(
        refused("mynode.example.org:"),
        NodeAddressError::MissingPort
    );
}

#[test]
fn port_zero_is_refused() {
    assert_eq!(refused("node.example:0"), NodeAddressError::PortOutOfRange);
}

#[test]
fn port_65536_is_refused() {
    assert_eq!(
        refused("node.example:65536"),
        NodeAddressError::PortOutOfRange
    );
}

#[test]
fn a_port_of_more_than_five_digits_is_refused() {
    assert_eq!(
        refused("node.example:000001"),
        NodeAddressError::PortOutOfRange
    );
}

#[test]
fn a_port_with_a_sign_or_a_letter_is_refused() {
    for text in [
        "node.example:+80",
        "node.example:-1",
        "node.example:8o",
        "node.example: 80",
    ] {
        assert_eq!(refused(text), NodeAddressError::PortNotANumber, "{text}");
    }
}

#[test]
fn an_empty_name_is_refused() {
    assert_eq!(refused(":2049"), NodeAddressError::EmptyHost);
}

#[test]
fn a_name_of_254_characters_is_refused() {
    let name = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(62)
    );
    assert_eq!(name.len(), 254);
    assert_eq!(refused(&format!("{name}:1")), NodeAddressError::HostTooLong);
}

#[test]
fn a_name_with_a_letter_of_another_alphabet_is_refused() {
    // The second `a` of the name is a Cyrillic letter that looks like the Latin one.
    for text in [
        "p\u{430}ypal.example:443",
        "b\u{fc}cher.example:443",
        "\u{4f8b}\u{3048}.jp:443",
    ] {
        assert_eq!(refused(text), NodeAddressError::HostCharacter, "{text}");
    }
}

#[test]
fn a_name_with_a_character_outside_letters_digits_hyphens_and_dots_is_refused() {
    for text in [
        "my_node.example:80",
        "my node.example:80",
        " node.example:80",
        "node.example :80",
        "node/example:80",
        "user@node.example:80",
        "https://node.example:80",
        "node.example\n:80",
        "node\0.example:80",
        "[::1]:80",
        "fe80::1:80",
        "node*.example:80",
    ] {
        assert_eq!(refused(text), NodeAddressError::HostCharacter, "{text:?}");
    }
}

#[test]
fn a_name_with_an_empty_part_is_refused() {
    for text in [
        ".node.example:80",
        "node.example.:80",
        "node..example:80",
        ".:80",
    ] {
        assert_eq!(refused(text), NodeAddressError::EmptyLabel, "{text}");
    }
}

#[test]
fn a_multiaddr_is_not_a_typed_node() {
    assert_eq!(
        refused("/dns/node.example/tcp/80:80"),
        NodeAddressError::HostCharacter
    );
}

// ---- the destination rule ----

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[test]
fn the_unspecified_addresses_are_refused() {
    for text in ["0.0.0.0", "::"] {
        assert_eq!(
            check_destination(ip(text)),
            Err(DestinationRefused),
            "{text}"
        );
    }
}

#[test]
fn multicast_addresses_are_refused() {
    for text in ["224.0.0.1", "239.255.255.250", "ff02::1", "ff0e::1"] {
        assert!(check_destination(ip(text)).is_err(), "{text}");
    }
}

#[test]
fn the_broadcast_address_is_refused() {
    assert!(check_destination(ip("255.255.255.255")).is_err());
}

#[test]
fn an_ipv4_address_inside_an_ipv6_address_is_judged_as_the_ipv4_address() {
    for text in [
        "::ffff:0.0.0.0",
        "::ffff:224.0.0.1",
        "::ffff:255.255.255.255",
    ] {
        assert!(check_destination(ip(text)).is_err(), "{text}");
    }
    assert!(check_destination(ip("::ffff:127.0.0.1")).is_ok());
}

#[test]
fn home_and_local_addresses_are_allowed() {
    for text in [
        "127.0.0.1",
        "::1",
        "10.0.0.5",
        "172.16.3.4",
        "192.168.1.20",
        "169.254.7.7",
        "fe80::1",
        "fd00::1",
        "93.184.216.34",
        "2606:2800:220:1::1",
    ] {
        assert_eq!(check_destination(ip(text)), Ok(()), "{text}");
    }
}

// ---- the stored form ----

#[test]
fn the_stored_form_of_a_name_keeps_the_node_id() {
    let id = fixed_peer_id(1);
    let known = KnownNode::checked(endpoint("mynode.example.org:2049"), id).unwrap();
    assert_eq!(
        known.address(),
        format!("/dns/mynode.example.org/tcp/2049/p2p/{id}")
    );
}

#[test]
fn the_stored_form_of_an_ipv4_literal_keeps_the_node_id() {
    let id = fixed_peer_id(2);
    let known = KnownNode::checked(endpoint("10.0.0.7:4001"), id).unwrap();
    assert_eq!(known.address(), format!("/ip4/10.0.0.7/tcp/4001/p2p/{id}"));
}

#[test]
fn a_stored_address_reads_back_to_the_node_that_wrote_it() {
    let id = fixed_peer_id(3);
    for typed in ["mynode.example.org:2049", "10.0.0.7:4001", "Node-1:1"] {
        let known = KnownNode::checked(endpoint(typed), id).unwrap();
        assert_eq!(KnownNode::parse(&known.address()), Ok(known), "{typed}");
    }
}

#[test]
fn a_stored_address_without_a_node_id_is_refused() {
    assert_eq!(
        KnownNode::parse("/dns/mynode.example.org/tcp/2049"),
        Err(NodeAddressError::NotAStoredAddress)
    );
}

#[test]
fn a_stored_address_of_another_shape_is_refused() {
    let id = fixed_peer_id(4);
    for text in [
        format!("/ip6/::1/tcp/4001/p2p/{id}"),
        format!("/dns4/node.example/tcp/4001/p2p/{id}"),
        format!("/ip4/10.0.0.7/udp/4001/quic-v1/p2p/{id}"),
        format!("/dns/node.example/tcp/4001/p2p/{id}/p2p/{id}"),
        format!("/dns/node.example/tcp/0/p2p/{id}"),
        format!("/dns/nodé.example/tcp/4001/p2p/{id}"),
        format!("/dns/-/tcp/4001/p2p/{id}/"),
        format!("node.example:4001/p2p/{id}"),
        String::new(),
    ] {
        assert_eq!(
            KnownNode::parse(&text),
            Err(NodeAddressError::NotAStoredAddress),
            "{text}"
        );
    }
}

#[test]
fn the_short_id_is_the_last_sixteen_characters_of_the_id() {
    let id = fixed_peer_id(5);
    let text = id.to_string();
    let known = KnownNode::checked(endpoint("node.example:1"), id).unwrap();
    assert_eq!(known.short_id().len(), 16);
    assert_eq!(known.short_id(), text[text.len() - 16..]);
}

#[test]
fn two_ids_that_differ_only_at_the_sixteenth_character_from_the_end_show_differently() {
    // An impostor that ground a key with the same last 15 characters must not pass.
    let genuine = format!("A{}", "x".repeat(15));
    let impostor = format!("B{}", "x".repeat(15));
    assert_ne!(last_characters(&genuine), last_characters(&impostor));
}

#[test]
fn a_text_shorter_than_the_short_form_is_shown_whole() {
    assert_eq!(last_characters("abc"), "abc");
}

// ---- the first-use rule ----

/// The address that every probe of these tests reports as the one that connected.
const CONNECTED: &str = "/ip4/192.0.2.7/tcp/2049";

/// A probe that answers with one id, and records the endpoints it was asked for.
struct Probe {
    answer: Result<PeerId, TransportError>,
    asked: std::sync::Mutex<Vec<String>>,
}

impl Probe {
    fn answering(id: PeerId) -> Self {
        Self {
            answer: Ok(id),
            asked: std::sync::Mutex::default(),
        }
    }

    fn failing() -> Self {
        Self {
            answer: Err(TransportError::TimedOut),
            asked: std::sync::Mutex::default(),
        }
    }
}

impl NodeProbe for Probe {
    fn authenticated_node(
        &self,
        endpoint: &NodeEndpoint,
    ) -> impl Future<Output = Result<ProbedNode, TransportError>> + MaybeSend {
        self.asked.lock().unwrap().push(endpoint.to_string());
        let answer = self
            .answer
            .clone()
            .map(|id| ProbedNode::new(id, CONNECTED.parse().unwrap()));
        async move { answer }
    }
}

#[tokio::test]
async fn the_first_connection_learns_the_id_the_handshake_proved() {
    let (typed, id) = (endpoint("mynode.example.org:2049"), fixed_peer_id(6));
    let probe = Probe::answering(id);

    let reached = reach_node(&probe, &typed, None).await.unwrap();

    assert!(reached.first_use());
    assert_eq!(reached.known(), &KnownNode::checked(typed, id).unwrap());
    assert_eq!(*probe.asked.lock().unwrap(), ["mynode.example.org:2049"]);
}

#[tokio::test]
async fn the_connected_address_is_the_one_the_probe_connected_and_the_peering_address_adds_the_id()
{
    // The typed name is a name a node cannot dial; the probe's address is an IP address.
    let (typed, id) = (endpoint("mynode.example.org:2049"), fixed_peer_id(6));

    let reached = reach_node(&Probe::answering(id), &typed, None)
        .await
        .unwrap();

    assert_eq!(
        reached.connected_address(),
        &CONNECTED.parse::<Multiaddr>().unwrap()
    );
    assert_eq!(reached.peering_address(), format!("{CONNECTED}/p2p/{id}"));
    // The stored form still keeps the typed name.
    assert_eq!(
        reached.known().address(),
        format!("/dns/mynode.example.org/tcp/2049/p2p/{id}")
    );
}

#[tokio::test]
async fn a_pinned_id_that_answers_again_is_kept_and_is_no_first_use() {
    let (typed, id) = (endpoint("mynode.example.org:2049"), fixed_peer_id(7));

    let reached = reach_node(&Probe::answering(id), &typed, Some(id))
        .await
        .unwrap();

    assert!(!reached.first_use());
    assert_eq!(reached.known().peer_id(), &id);
}

#[tokio::test]
async fn a_different_id_is_refused_and_names_both_ends() {
    let (typed, pinned, answered) = (
        endpoint("node.example:1"),
        fixed_peer_id(8),
        fixed_peer_id(9),
    );

    let error = reach_node(&Probe::answering(answered), &typed, Some(pinned))
        .await
        .unwrap_err();

    let ReachError::DifferentNodeAnswered(different) = error else {
        panic!("a different id is a refusal: {error:?}");
    };
    assert_eq!(
        different.pinned_short(),
        KnownNode::checked(typed.clone(), pinned)
            .unwrap()
            .short_id()
    );
    assert_eq!(
        different.answered_short(),
        KnownNode::checked(typed, answered).unwrap().short_id()
    );
    assert_ne!(different.pinned_short(), different.answered_short());
}

#[tokio::test]
async fn the_refusal_of_a_different_node_reads_as_a_different_node_answered() {
    let typed = endpoint("node.example:1");
    let error = reach_node(
        &Probe::answering(fixed_peer_id(1)),
        &typed,
        Some(fixed_peer_id(2)),
    )
    .await
    .unwrap_err();
    assert_eq!(error.to_string(), "a different node answered");
}

#[tokio::test]
async fn accepting_the_new_id_pins_the_node_that_answered() {
    let (typed, pinned, answered) = (
        endpoint("node.example:1"),
        fixed_peer_id(1),
        fixed_peer_id(2),
    );
    let ReachError::DifferentNodeAnswered(different) =
        reach_node(&Probe::answering(answered), &typed, Some(pinned))
            .await
            .unwrap_err()
    else {
        panic!("a different id is a refusal");
    };

    let accepted: KnownNode = different.accept_new_id();

    assert_eq!(
        accepted,
        KnownNode::checked(typed.clone(), answered).unwrap()
    );
    let again = reach_node(
        &Probe::answering(answered),
        &typed,
        Some(*accepted.peer_id()),
    )
    .await
    .unwrap();
    assert!(!again.first_use());
}

#[tokio::test]
async fn a_failed_connection_is_a_transport_error_and_pins_nothing() {
    let typed = endpoint("node.example:1");
    let error = reach_node(&Probe::failing(), &typed, None)
        .await
        .unwrap_err();
    assert_eq!(error, ReachError::Transport(TransportError::TimedOut));
}
