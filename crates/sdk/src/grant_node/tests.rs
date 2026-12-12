// SPDX-License-Identifier: AGPL-3.0-only
//! The canonical check of the node a write grant names, with real multiaddrs.

use pigeon_crypto::write_grant::GrantNode;

use super::{address_of_node, node_for_tests, node_of_address};
use crate::{error::SdkError, test_profile_net::address};

#[test]
fn a_canonical_address_becomes_a_node_and_reads_back_as_the_same_text() {
    let text = address(3);

    let node = node_of_address(&text).expect("a canonical address");

    assert_eq!(address_of_node(&node), Some(text));
    assert_eq!(node, node_for_tests(3));
}

#[test]
fn an_address_that_is_not_canonical_names_no_node() {
    for text in [
        "",
        "node-a",
        "/ip4/127.0.0.1/tcp/4001",
        "/ip4/127.0.0.1/tcp/4001/p2p/not-a-peer-id",
        "/dns4/example.org/tcp/4001/p2p/",
    ] {
        assert!(
            matches!(node_of_address(text), Err(SdkError::GrantNodeInvalid)),
            "{text:?}"
        );
    }
}

#[test]
fn bytes_that_are_not_a_canonical_node_address_read_as_none() {
    let valid = node_for_tests(1);
    let mut trailing = valid.as_bytes().to_vec();
    trailing.push(0);
    let mut cut = valid.as_bytes().to_vec();
    cut.truncate(cut.len() - 1);
    let mut no_peer = valid.as_bytes().to_vec();
    no_peer.truncate(8);

    for (case, bytes) in [
        ("garbage", vec![0xff; 12]),
        ("one byte after the address", trailing),
        ("cut inside the peer id", cut),
        ("no peer id", no_peer),
    ] {
        let node = GrantNode::new(&bytes).expect("a length the field allows");
        assert_eq!(address_of_node(&node), None, "{case}");
    }
}

#[test]
fn a_node_of_the_longest_length_the_field_allows_but_not_an_address_reads_as_none() {
    let node = GrantNode::new(&[0x04; 255]).expect("255 bytes");

    assert_eq!(address_of_node(&node), None);
}
