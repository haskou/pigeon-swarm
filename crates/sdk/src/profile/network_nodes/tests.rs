// SPDX-License-Identifier: AGPL-3.0-only
//! The nodes kept for a network on a real profile: their order, their cap, the bytes of the
//! record, and every stored value that the reader refuses.

use super::{FORMAT, MAX_NODES_PER_NETWORK, record_name};
use crate::{
    error::SdkError,
    profile::{Profile, StoredNode},
    test_network::{fixed_peer_id, network},
    test_support::seed::PASSWORD,
};

const SEED: &[u8] = pigeon_crypto::mothers::provisioning_a();
const FAMILY: &[u8] = b"family";

fn node(index: u8) -> StoredNode {
    let peer = fixed_peer_id(index);
    StoredNode::from_text(&format!("/ip4/10.0.0.{index}/tcp/4001/p2p/{peer}")).unwrap()
}

fn nodes(indexes: &[u8]) -> Vec<StoredNode> {
    indexes.iter().copied().map(node).collect()
}

/// A record in the layout of the module, with the count `count`.
fn record(count: u8, nodes: &[StoredNode]) -> Vec<u8> {
    let mut record = vec![FORMAT, count];
    for node in nodes {
        let address: &[u8] = node.address().as_ref();
        record.push(u8::try_from(address.len()).unwrap());
        record.extend_from_slice(address);
    }
    record
}

fn profile() -> (tempfile::TempDir, Profile) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let profile = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    (directory, profile)
}

fn keep(profile: &Profile, indexes: impl IntoIterator<Item = u8>) {
    for index in indexes {
        let family = network(FAMILY);
        profile.keep_node_of_network(&family, node(index)).unwrap();
    }
}

fn kept(profile: &Profile) -> Vec<StoredNode> {
    profile.nodes_of_network(&network(FAMILY)).unwrap()
}

#[test]
fn the_nodes_of_a_network_are_read_back_newest_first_and_none_twice() {
    let (_directory, profile) = profile();
    assert_eq!(kept(&profile), []);

    keep(&profile, [1, 2, 1]);

    assert_eq!(kept(&profile), nodes(&[1, 2]));
    let work = profile.nodes_of_network(&network(b"work")).unwrap();
    assert_eq!(work, [], "another network has its own record");
    let stored = profile.database.get(&record_name(&network(FAMILY)));
    assert_eq!(*stored.unwrap().unwrap(), record(2, &nodes(&[1, 2])));
}

#[test]
fn the_oldest_node_above_the_cap_goes() {
    let (_directory, profile) = profile();
    let all = u8::try_from(MAX_NODES_PER_NETWORK).unwrap() + 1;

    keep(&profile, 1..=all);

    let newest_first: Vec<u8> = (2..=all).rev().collect();
    assert_eq!(kept(&profile), nodes(&newest_first));
}

#[test]
fn a_damaged_record_is_an_error_and_the_next_node_replaces_it() {
    let (_directory, profile) = profile();
    let family = network(FAMILY);
    let mut longer = record(1, &nodes(&[1]));
    longer.push(0);
    let mut other_format = record(1, &nodes(&[1]));
    other_format[0] = FORMAT + 1;
    let damaged = [
        ("empty", Vec::new()),
        ("another format", other_format),
        ("no node", record(0, &[])),
        ("fewer than it says", record(2, &nodes(&[1]))),
        ("a byte too many", longer),
        ("one node twice", record(2, &nodes(&[1, 1]))),
        (
            "over the cap",
            record(9, &nodes(&[1, 2, 3, 4, 5, 6, 7, 8, 9])),
        ),
        ("no address", vec![FORMAT, 1, 1, 0xff]),
    ];
    for (case, bytes) in damaged {
        profile.database.put(&record_name(&family), &bytes).unwrap();

        let read = profile.nodes_of_network(&family);
        assert_eq!(read, Err(SdkError::NodeAddressMalformed), "{case}");

        keep(&profile, [3]);
        assert_eq!(kept(&profile), nodes(&[3]), "{case}");
    }
}
