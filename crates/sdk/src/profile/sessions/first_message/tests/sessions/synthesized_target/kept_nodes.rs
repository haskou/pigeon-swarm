// SPDX-License-Identifier: AGPL-3.0-only
//! What the traffic with a contact does to the nodes kept with it (ADR 0021 section 2.16.1,
//! item 4): a send or an accept by a card, a fan-out add and a received grant neither write nor
//! delete them, and a kept node that is silent leaves a text queued with no other node asked. Every
//! state is read after the profile is opened again.

use pigeon_store::correspondents::{self, AcceptedBy};

use super::*;

/// The nodes kept with `peer` in the profile of `owner`; empty for none.
fn kept(owner: &Party, peer: &Party) -> Vec<String> {
    owner
        .profile
        .kept_nodes_of_contact(&peer.account_id())
        .unwrap()
        .map(|card| card.node_addresses().map(str::to_owned).collect())
        .unwrap_or_default()
}

/// Alice adds Bob by a card of node `index`, which serves his records.
async fn add_by_card(alice: &Party, bob: &Party, index: u8) {
    let mesh: Mesh = Mesh::default();
    let account = *bob.account_id().as_bytes();
    mesh.serve_records(account, bob.identity_doc.clone(), bob.device_list.clone());
    Messenger::new(mesh, &alice.profile, clock())
        .unwrap()
        .add_contact(&crate::NetworkId::public(), &card_at(bob, index))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_silent_kept_node_leaves_the_text_queued() {
    let (mut alice, bob) = (party("alice", 3).await, party("bob", 3).await);
    add_by_card(&alice, &bob, 3).await;
    alice.restart();
    // Every node but the kept one would serve Bob's records.
    let mesh: Mesh = Mesh::default();
    let account = *bob.account_id().as_bytes();
    mesh.serve_records(account, bob.identity_doc.clone(), bob.device_list.clone());
    mesh.silence(&node_address(3));
    let messenger = Messenger::new(mesh.clone(), &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();
    let before = mesh.directory_connections().len();

    let sent = messenger
        .send(&mut inbox, &target, &network, b"waits for the kept node")
        .await
        .unwrap();

    assert!(
        matches!(sent.devices(), [(_, Delivery::Queued)]),
        "{sent:?}"
    );
    assert_eq!(
        mesh.directory_connections().split_off(before),
        [node_address(3)],
        "the own directory node is not asked instead"
    );
    assert_eq!((mesh.intro_attempts(), mesh.all_put_attempts()), (0, 0));
}

/// The node of `node`, for a second messenger over it.
fn again(node: &OneNode) -> OneNode {
    OneNode {
        directory: std::sync::Arc::clone(&node.directory),
        mesh: node.mesh.clone(),
    }
}

#[tokio::test]
async fn a_received_grant_leaves_the_kept_nodes() {
    let (mut alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    add_by_card(&alice, &bob, 3).await;
    // The mailbox of Alice in the network: a grant with no mailbox to answer from is dropped.
    Messenger::new(again(&node), &alice.profile, clock())
        .unwrap()
        .publish_inbox(&network, &roles)
        .await
        .unwrap();

    for (grant_node, version) in [(1, 1), (4, 2)] {
        keep_grant_at(&alice, &bob, grant_node, version);
        alice.restart();
        let held = alice.profile.held_grant_version(&bob.remote(), &public());
        assert_eq!(held, Ok(Some(version)), "the grant is held");
        assert_eq!(kept(&alice, &bob), [node_address(3)]);
    }

    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();
    let sent = messenger
        .send(&mut inbox, &target, &network, b"to bob")
        .await
        .unwrap();
    assert!(matches!(sent.devices(), [(_, Delivery::Put)]), "{sent:?}");
    assert_eq!(mesh.put_addresses(), [node_address(4)], "the grant's node");
}

#[tokio::test]
async fn a_fan_out_add_writes_and_deletes_no_kept_nodes() {
    let (mut alice, mut bob) = (party("alice", 3).await, party("bob", 3).await);
    let (bob_id, document) = (bob.account_id(), bob.identity_doc.clone());

    alice
        .profile
        .fetch_and_add_contact(&mut bob.served, &bob_id, &document)
        .await
        .unwrap();
    alice.restart();
    assert_eq!(kept(&alice, &bob), Vec::<String>::new());

    // The control: the add by card writes them.
    add_by_card(&alice, &bob, 3).await;
    alice
        .profile
        .fetch_and_add_contact(&mut bob.served, &bob_id, &document)
        .await
        .unwrap();
    alice.restart();
    assert_eq!(kept(&alice, &bob), [node_address(3)]);
}

/// How `owner` accepted `peer`, as its profile file says it.
fn accepted_by(owner: &Party, peer: &Party) -> AcceptedBy {
    let accepted = correspondents::accepted_by(&owner.profile.database, &peer.account_id());
    accepted.unwrap().expect("an accepted contact")
}

#[tokio::test]
async fn a_fan_out_add_stays_not_known() {
    let mut alice = party("alice", 3).await;
    let (mut bob, carol) = (party("bob", 3).await, party("carol", 3).await);
    let (bob_id, document) = (bob.account_id(), bob.identity_doc.clone());
    alice
        .profile
        .database
        .transaction(|writes| correspondents::add_carried_in(writes, bob_id.as_bytes()))
        .unwrap();

    alice
        .profile
        .fetch_and_add_contact(&mut bob.served, &bob_id, &document)
        .await
        .unwrap();
    add_by_card(&alice, &bob, 3).await;
    // The control: the add by card of an account that was not carried.
    add_by_card(&alice, &carol, 4).await;
    alice.restart();

    assert_eq!(accepted_by(&alice, &bob), AcceptedBy::NotKnown);
    assert_eq!(accepted_by(&alice, &carol), AcceptedBy::Card);
}

/// Alice accepts and writes to Bob by a card he issued that names node 4.
async fn accept_and_send_by_card(alice: &Party, bob: &Party, node: OneNode) {
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger
        .publish_inbox(&network, &split_roles())
        .await
        .unwrap();
    let card = card_at(bob, 4);
    messenger.accept(&mut inbox, &card, &network).await.unwrap();
    messenger
        .send(&mut inbox, &card, &network, b"by card")
        .await
        .unwrap();
}

#[tokio::test]
async fn an_accept_and_a_send_with_a_card_write_and_replace_no_kept_nodes() {
    let (mut alice, bob, node) = scene(false).await;

    accept_and_send_by_card(&alice, &bob, again(&node)).await;
    alice.restart();
    assert_eq!(kept(&alice, &bob), Vec::<String>::new());

    add_by_card(&alice, &bob, 3).await;
    accept_and_send_by_card(&alice, &bob, node).await;
    alice.restart();
    assert_eq!(kept(&alice, &bob), [node_address(3)]);
}
