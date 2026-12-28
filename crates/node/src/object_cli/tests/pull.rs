// SPDX-License-Identifier: AGPL-3.0-only
//! What `pull` refuses before it writes an order, and its answer for an object that is there.
//! The pulls themselves need a running node: `tests/integration/object_pull.rs`.

use libp2p::PeerId;
use pigeon_platform::clock::SystemClock;

use super::*;
use crate::{
    config::{MailboxAdmissionMode, parse_peer_addr},
    status::{NodeStatus, unix_now},
    status_file::write_status,
};

/// An address of a new peer.
fn address() -> String {
    format!("/ip4/203.0.114.7/tcp/4001/p2p/{}", PeerId::random())
}

fn pull(root: ObjectRoot, addresses: &[String]) -> ObjectAction {
    let peers = addresses.iter().map(|text| parse_peer_addr(text).unwrap());
    ObjectAction::Pull {
        root,
        peers: peers.collect(),
    }
}

/// Says that a node wrote its status `age` seconds ago.
fn node_ran(place: &Place, age: u64) {
    let status = NodeStatus {
        updated_unix_secs: unix_now(&SystemClock) - age,
        listen_addresses: 1,
        store_writable: true,
        admission: MailboxAdmissionMode::Open,
        registered_mailboxes: 0,
        max_mailboxes: 250,
        authenticated_peers: 0,
        relay_bytes: 0,
        forwarded_bytes: 0,
        forwarding_refused: 0,
    };
    write_status(&place.data_dir, &status).unwrap();
}

/// A place where a node runs and holds one object in the public network and in the private one.
fn holding() -> (Place, ObjectRoot) {
    let place = Place::new();
    let object = &frozen_objects()[2];
    let small = [&CAP[..], &["--data-plane-block-kib", "64"]].concat();
    for private in [false, true] {
        let import = place.import(&object.object);
        place.run_in(private, &small, import).unwrap();
    }
    node_ran(&place, 0);
    (place, object.root)
}

/// Nobody would take the order, and the command would wait for ever.
#[test]
fn without_a_cap_or_a_running_node_no_order_is_written() {
    let place = Place::new();
    let root = ObjectRoot::new([0x5a; 32]);
    let refused = place.run(&[], pull(root, &[address()]));
    assert!(
        matches!(refused, Err(ObjectCliError::NoStoreCap)),
        "{refused:?}"
    );
    let refused = place.run(&CAP, pull(root, &[address()]));
    assert!(
        matches!(
            refused,
            Err(ObjectCliError::NoNode(Unhealthy::StatusMissing))
        ),
        "{refused:?}"
    );
    assert_eq!(entries_below(&place.data_dir), [""; 0].map(PathBuf::from));

    node_ran(&place, 3_600);
    let before = entries_below(&place.data_dir);
    let refused = place.run(&CAP, pull(root, &[address()]));
    assert!(
        matches!(
            refused,
            Err(ObjectCliError::NoNode(Unhealthy::Stale { .. }))
        ),
        "{refused:?}"
    );
    assert_eq!(entries_below(&place.data_dir), before);
}

#[test]
fn an_order_names_1_to_8_nodes_and_none_through_a_relay() {
    let (place, root) = holding();
    let line = format!(
        "pulled object={} bytes=65537\n",
        hex::encode(root.as_bytes())
    );
    let addresses = |count: usize| -> Vec<String> { (0..count).map(|_| address()).collect() };
    for count in [1, 8] {
        let answer = place.run(&CAP, pull(root, &addresses(count)));
        assert_eq!(answer.unwrap(), line, "{count} addresses");
    }
    for count in [0, 9] {
        let refused = place.run(&CAP, pull(root, &addresses(count)));
        assert!(
            matches!(
                refused,
                Err(ObjectCliError::PullPeers(PullPeersError::Count))
            ),
            "{count} addresses: {refused:?}"
        );
    }
    let through = format!("{}/p2p-circuit/p2p/{}", address(), PeerId::random());
    let refused = place.run(&CAP, pull(root, &[address(), through]));
    assert!(
        matches!(
            refused,
            Err(ObjectCliError::PullPeers(PullPeersError::Relayed))
        ),
        "{refused:?}"
    );
}

#[test]
fn a_pull_of_a_private_network_takes_only_nodes_that_the_owner_lists() {
    let (place, root) = holding();
    let (listed, other) = (address(), address());
    let flag = format!("6f6e65={listed}");
    let options = [&CAP[..], &["--private-peer", &flag]].concat();
    let line = format!(
        "pulled object={} bytes=65537\n",
        hex::encode(root.as_bytes())
    );

    let answer = place.run_in(true, &options, pull(root, std::slice::from_ref(&listed)));
    assert_eq!(answer.unwrap(), line);
    let refused = place.run_in(true, &options, pull(root, &[listed, other.clone()]));
    assert!(
        matches!(refused, Err(ObjectCliError::UnlistedPeer)),
        "{refused:?}"
    );
    // On the public network the owner names any node.
    assert_eq!(place.run(&options, pull(root, &[other])).unwrap(), line);
}
