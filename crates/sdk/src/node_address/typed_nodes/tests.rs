// SPDX-License-Identifier: AGPL-3.0-only
//! `TypedNodes::holds`: an address is typed only when it is one of the typed ones as a parsed
//! multiaddr with its node id.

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

#[test]
fn the_third_party_setting_is_public_only_by_default() {
    assert_eq!(
        ThirdPartyAddresses::default(),
        ThirdPartyAddresses::PublicOnly
    );
}
