// SPDX-License-Identifier: AGPL-3.0-only
//! What the client sends to hear which networks a node serves to its account, and what it takes
//! from the answer. The account is published at a real node; the one that is asked is scripted.

use pigeon_crypto::network_access_proof::AccessConnection;
use pigeon_proto::identity_records::NetworkId as ProtoNetworkId;
use pigeon_sdk::NetworkStanding;

use super::{
    node::{Did, PrivateNode, Script},
    soon,
};
use crate::support::{connector, contact::Contact, node_process::NodeProcess};

const NOT_HERE: NetworkStanding = NetworkStanding::NotAvailableFromThisNode { reach: Vec::new() };

/// An account in the networks `n1`, `n2` and `public`.
async fn account() -> Contact {
    let (_node, address) = NodeProcess::identities();
    Contact::published_in(&address, &[b"n1", b"n2", b"public"]).await
}

/// What the node at `address` says of `n1`, `n2` and `public`, in this order.
async fn standings(contact: &Contact, address: &str) -> [NetworkStanding; 3] {
    let connector = connector();
    let networks = soon(contact.profile.networks_at_node(&connector, address))
        .await
        .unwrap();
    let names: Vec<_> = networks.iter().map(|at| at.network.as_bytes()).collect();
    assert_eq!(names, [&b"n1"[..], b"n2", b"public"]);
    let standings: Vec<_> = networks.into_iter().map(|at| at.standing).collect();
    standings.try_into().unwrap()
}

#[tokio::test]
async fn the_list_is_asked_with_one_proof_on_a_connection_that_opens_no_network() {
    let contact = account().await;
    let account_id = *contact.account_id.as_bytes();
    let node = PrivateNode::start(Script::Lists { incomplete: false }).await;

    let [listed, left_out, public] = standings(&contact, node.address()).await;

    assert_eq!(listed, NetworkStanding::Available);
    assert_eq!(left_out, NOT_HERE);
    assert_eq!(public, NetworkStanding::Available);
    node.until_done(3).await;
    let log = node.log();
    assert_eq!(log[0].1, Did::AskAccessChallenge(account_id));
    let (client, Did::Prove(proof)) = &log[1] else {
        panic!("a proof was due: {log:?}");
    };
    let connection = AccessConnection {
        network_id: &ProtoNetworkId::new(b"public".to_vec()).unwrap(),
        node_peer_id: &node.peer().to_bytes(),
        client_peer_id: &client.to_bytes(),
    };
    let proven = connection.verify(proof).unwrap();
    assert_eq!(*proven.account_id(), account_id);
    assert_eq!(log[2].1, Did::Close);
    assert_eq!(log.len(), 3);
}

#[tokio::test]
async fn an_incomplete_list_does_not_say_what_it_leaves_out() {
    let contact = account().await;
    let node = PrivateNode::start(Script::Lists { incomplete: true }).await;

    let [listed, left_out, public] = standings(&contact, node.address()).await;

    assert_eq!(listed, NetworkStanding::Available);
    assert_eq!(left_out, NetworkStanding::NotKnown);
    assert_eq!(public, NetworkStanding::Available);
}

#[tokio::test]
async fn a_refused_proof_says_nothing_of_any_network() {
    let contact = account().await;
    let node = PrivateNode::start(Script::RefusesTheProof).await;

    let standings = standings(&contact, node.address()).await;

    assert_eq!(standings, [const { NetworkStanding::NotKnown }; 3]);
}
