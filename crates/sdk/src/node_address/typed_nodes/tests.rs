// SPDX-License-Identifier: AGPL-3.0-only
//! `TypedNodes::holds`: an address is typed only when it is one of the typed ones as a parsed
//! multiaddr with its node id. `TypedNodes::only_node_named_by`: another spelling leads to the
//! typed address only when its node id is the one id that was typed.

use super::{ThirdPartyAddresses, TypedNodes};

const NODE: &str = "12D3KooWDpJ7As7BWAwRMfu1VU2WCvtNk4UufnuMtMkNfbPcwVXr";
const OTHER_NODE: &str = "12D3KooWRwiPkkrH7V9ycCazhdbHNfuDiXaEHaSvCDnoKoyPRX6h";

fn typed() -> TypedNodes {
    TypedNodes::new([format!("/dns/node.example/tcp/4001/p2p/{NODE}").as_str()])
}

#[test]
fn an_address_equal_to_a_typed_one_is_held() {
    assert!(typed().holds(&format!("/dns/node.example/tcp/4001/p2p/{NODE}")));
}

#[test]
fn the_same_host_with_another_node_id_is_not_held() {
    assert!(!typed().holds(&format!("/dns/node.example/tcp/4001/p2p/{OTHER_NODE}")));
}

#[test]
fn another_host_or_port_is_not_held() {
    assert!(!typed().holds(&format!("/dns/other.example/tcp/4001/p2p/{NODE}")));
    assert!(!typed().holds(&format!("/dns/node.example/tcp/4002/p2p/{NODE}")));
    assert!(!typed().holds(&format!("/ip4/127.0.0.1/tcp/4001/p2p/{NODE}")));
}

#[test]
fn a_name_that_differs_only_in_case_is_not_held() {
    assert!(!typed().holds(&format!("/dns/Node.Example/tcp/4001/p2p/{NODE}")));
}

#[test]
fn an_address_without_the_node_id_is_not_held() {
    assert!(!typed().holds("/dns/node.example/tcp/4001"));
}

#[test]
fn a_text_that_is_not_a_multiaddr_is_not_held_and_not_kept() {
    assert!(!typed().holds("node.example:4001"));
    let nodes = TypedNodes::new(["node.example:4001", "not an address"]);
    assert_eq!(nodes, TypedNodes::default());
    assert!(!nodes.holds("node.example:4001"));
}

#[test]
fn nothing_is_typed_by_default() {
    assert!(!TypedNodes::default().holds(&format!("/ip4/127.0.0.1/tcp/4001/p2p/{NODE}")));
}

/// The address that `address` leads to when the person typed `typed`.
fn led_to(typed: &[&String], address: &str) -> Option<String> {
    TypedNodes::new(typed.iter().map(|text| text.as_str()))
        .only_node_named_by(address)
        .map(ToString::to_string)
}

#[test]
fn another_spelling_of_the_one_typed_node_leads_to_the_typed_address() {
    let typed = format!("/dns/node.example/tcp/4001/p2p/{NODE}");
    for other in [
        format!("/ip4/127.0.0.1/tcp/4001/p2p/{NODE}"),
        format!("/dns/Node.Example/udp/4002/quic-v1/p2p/{NODE}"),
    ] {
        assert_eq!(led_to(&[&typed], &other), Some(typed.clone()));
    }
}

#[test]
fn an_address_with_another_node_id_leads_to_no_typed_address() {
    let typed = format!("/dns/node.example/tcp/4001/p2p/{NODE}");
    let other = format!("/dns/node.example/tcp/4001/p2p/{OTHER_NODE}");
    assert_eq!(led_to(&[&typed], &other), None);
}

#[test]
fn with_two_typed_node_ids_no_address_leads_to_a_typed_one() {
    let first = format!("/dns/node.example/tcp/4001/p2p/{NODE}");
    let second = format!("/dns/other.example/tcp/4001/p2p/{OTHER_NODE}");
    let named = format!("/ip4/127.0.0.1/tcp/4001/p2p/{NODE}");
    assert_eq!(led_to(&[&first, &second], &named), None);
    assert_eq!(led_to(&[&second, &first], &named), None);
}

#[test]
fn a_typed_address_without_a_node_id_counts_as_another_node() {
    let typed = format!("/dns/node.example/tcp/4001/p2p/{NODE}");
    let bare = "/dns/node.example/tcp/4001".to_owned();
    let named = format!("/ip4/127.0.0.1/tcp/4001/p2p/{NODE}");
    assert_eq!(led_to(&[&typed, &bare], &named), None);
    assert_eq!(led_to(&[&bare], &named), None);
}

#[test]
fn two_typed_spellings_of_one_node_lead_to_the_first_one() {
    let first = format!("/dns/node.example/tcp/4001/p2p/{NODE}");
    let second = format!("/ip4/192.168.1.1/tcp/4001/p2p/{NODE}");
    let named = format!("/ip4/127.0.0.1/tcp/4001/p2p/{NODE}");
    assert_eq!(led_to(&[&first, &second], &named), Some(first));
}

#[test]
fn the_node_of_a_relayed_address_is_the_last_id_of_it() {
    let typed = format!("/dns/node.example/tcp/4001/p2p/{NODE}");
    let through = |relay: &str, node: &str| {
        format!("/ip4/127.0.0.1/tcp/4001/p2p/{relay}/p2p-circuit/p2p/{node}")
    };
    assert_eq!(
        led_to(&[&typed], &through(OTHER_NODE, NODE)),
        Some(typed.clone())
    );
    assert_eq!(led_to(&[&typed], &through(NODE, OTHER_NODE)), None);
}

#[test]
fn an_address_that_names_no_node_and_an_empty_list_lead_to_nothing() {
    let typed = format!("/dns/node.example/tcp/4001/p2p/{NODE}");
    for nameless in ["/dns/node.example/tcp/4001", "node.example:4001"] {
        assert_eq!(led_to(&[&typed], nameless), None);
    }
    assert_eq!(led_to(&[], &typed), None);
}

#[test]
fn the_third_party_setting_is_public_only_by_default() {
    assert_eq!(
        ThirdPartyAddresses::default(),
        ThirdPartyAddresses::PublicOnly
    );
}
