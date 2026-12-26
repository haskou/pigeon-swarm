// SPDX-License-Identifier: AGPL-3.0-only
//! The nodes of a card and the refusals of a `Put` (ADR 0021 sections 2.3, 2.7 and 2.13; spec section 4.5.12),
//! against real `pigeon-node` binaries. A card names the node of the mailbox
//! first and the intro nodes after it: a sender puts only to the first, and asks
//! the directory, the bundle and the intro of the others only. `Recording` shows
//! which node saw what, on which class of connection.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support::bundle_wire::BundleDirectory;
use std::sync::Arc;

use libp2p::PeerId;
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::RecordKind;
use pigeon_sdk::{
    AccountId, ContactCard, Messenger, NodeRoles, Profile,
    directory::DirectoryClient,
    error::SdkError,
    messenger::Delivery,
    port::{DirectoryConnector, NodeConnector},
};

use super::{Device, bob_has_granted_alice, roles_of};
use crate::support::{
    contact::Contact, networks::network, node_process::NodeProcess, recording_connector::Recording,
};

/// An address no node listens on: the connection is refused at once.
pub(crate) fn dead_address(port: u16) -> String {
    format!("/ip4/127.0.0.1/tcp/{port}/p2p/{}", PeerId::random())
}

/// Copies the identity record and the device list of the account of `profile` to
/// the node at `address`. A node that holds no bundle of it then answers the
/// directory for the account and cannot start a session with it.
pub(super) async fn publish_records_at(profile: &Profile, account_id: &AccountId, address: &str) {
    let records = profile.published_records(account_id).unwrap().unwrap();
    let (identity_doc, device_list) = records.records_to_hand_out().unwrap();
    let mut directory = DirectoryClient::new(
        crate::support::connector()
            .connect_directory(pigeon_sdk::port::NetworkEntry::public(), address)
            .await
            .unwrap(),
    );
    for (kind, bytes) in [
        (RecordKind::IdentityDoc, identity_doc),
        (RecordKind::DeviceList, device_list),
    ] {
        directory
            .publish_record(
                kind,
                bytes.to_vec(),
                profile.send_permit_for_test().unwrap(),
            )
            .await
            .unwrap();
    }
}

/// Bob moves to the next version of his mailbox with a new write key and
/// registers it: every grant Alice holds for the old key is stale.
async fn bob_rotates_his_mailbox<C>(bob: &Device<'_, C>, roles: &NodeRoles)
where
    C: NodeConnector + DirectoryConnector,
{
    let mailbox = bob
        .contact
        .profile
        .mailbox_for_test(&network())
        .unwrap()
        .unwrap();
    bob.contact
        .profile
        .rotate_mailbox_for_test(&mailbox, &SystemClock)
        .unwrap();
    // Registers the rotated version; the one receiver of Bob stays `bob.inbox`
    // (the mailbox key, which reads, did not change).
    drop(
        bob.messenger
            .publish_inbox(&network(), roles)
            .await
            .unwrap(),
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_denied_put_reads_the_own_mailbox_on_a_class_u_connection_then_falls_back_to_intro() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let recording = Recording::new();
    let mut alice_device = Device::start(&alice, recording.clone(), &roles).await;
    let mut bob_device = Device::start(&bob, crate::support::connector(), &roles).await;
    bob_has_granted_alice(&mut alice_device, &mut bob_device).await;
    // Bob's mailbox now has another write key: the grant Alice holds is stale,
    // and the node answers `DENIED` to a `Put` that carries it.
    bob_rotates_his_mailbox(&bob_device, &roles).await;
    recording.clear();

    let report = alice_device.send(&bob_device.card, b"after rotation").await;

    assert_eq!(report.devices(), &[(bob.device, Delivery::Intro)]);
    let steps: Vec<&str> = recording
        .events()
        .into_iter()
        .map(|event| event.what)
        .filter(|what| ["put", "fetch", "send_intro"].contains(what))
        .collect();
    assert_eq!(
        steps,
        ["put", "fetch", "send_intro"],
        "one refused put, one read of the own mailbox (class U), then the intro"
    );
    assert_eq!(bob_device.next_message().await, b"after rotation");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_denied_put_whose_own_mailbox_read_brings_a_new_grant_is_retried_by_put() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let recording = Recording::new();
    let mut alice_device = Device::start(&alice, recording.clone(), &roles).await;
    let mut bob_device = Device::start(&bob, crate::support::connector(), &roles).await;
    bob_has_granted_alice(&mut alice_device, &mut bob_device).await;
    // Alice writes by `Put`: her message carries her grant, so Bob can write
    // to her by `Put` too.
    let second = alice_device.send(&bob_device.card, b"second").await;
    assert_eq!(second.devices(), &[(bob.device, Delivery::Put)]);
    assert_eq!(bob_device.next_message().await, b"second");
    // Bob rotates and writes to Alice by `Put`: his message carries the grant
    // of the new write key, and waits in Alice's mailbox, unread.
    bob_rotates_his_mailbox(&bob_device, &roles).await;
    let from_bob = bob_device.send(&alice_device.card, b"from bob").await;
    assert_eq!(from_bob.devices(), &[(alice.device, Delivery::Put)]);
    recording.clear();

    let report = alice_device.send(&bob_device.card, b"third").await;

    assert_eq!(
        report.devices(),
        &[(bob.device, Delivery::Put)],
        "the retry with the new grant went by Put, not by the intro queue"
    );
    let steps: Vec<&str> = recording
        .events()
        .into_iter()
        .map(|event| event.what)
        .filter(|what| ["put", "fetch", "send_intro"].contains(what))
        .collect();
    assert_eq!(steps, ["put", "fetch", "put"]);
    assert_eq!(
        alice_device.next_message().await,
        b"from bob",
        "the message the send's read opened was kept for the next poll"
    );
    assert_eq!(bob_device.next_message().await, b"third");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_put_to_a_node_that_cannot_be_reached_stays_queued_and_asks_no_ticket() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let recording = Recording::new();
    let mut alice_device = Device::start(&alice, recording.clone(), &roles).await;
    let mut bob_device = Device::start(&bob, crate::support::connector(), &roles).await;
    bob_has_granted_alice(&mut alice_device, &mut bob_device).await;
    // The node the grant names does not answer the `Put`.
    recording.fail_puts();
    recording.clear();

    let report = alice_device
        .send(&bob_device.card, b"never delivered")
        .await;

    assert!(
        matches!(report.devices(), [(_, Delivery::Queued)]),
        "{report:?}"
    );
    assert_eq!(
        report.copies().len(),
        1,
        "the copy is kept to be sent again"
    );
    assert!(!report.taken_for_every_device());
    assert!(
        recording.addresses_with("send_intro").is_empty(),
        "a failed Put takes no intro ticket"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_directory_is_asked_of_the_first_intro_node_that_answers_and_never_of_card_zero() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (_empty_node, empty_address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let recording = Recording::new();
    let mut alice_device = Device::start(&alice, recording.clone(), &roles_of(&address)).await;
    // Card: the mailbox node (never asked), a node nobody listens on, a node
    // that connects and holds none of Bob's records, and the node that does.
    let (mailbox_node, unreachable_node) = (dead_address(1), dead_address(2));
    let card = ContactCard::new(
        &bob.account_id,
        &[
            mailbox_node.clone(),
            unreachable_node.clone(),
            empty_address.clone(),
            address.clone(),
        ],
    )
    .unwrap();
    recording.clear();

    let report = alice_device.send(&card, b"hello").await;

    assert_eq!(report.devices(), &[(bob.device, Delivery::Intro)]);
    assert!(
        recording.whats_at(&mailbox_node).is_empty(),
        "card[0] is the mailbox node: no directory, no bundle, no intro"
    );
    assert!(
        recording.whats_at(&empty_address).contains(&"fetch_record"),
        "the node that connects was asked and passed over"
    );
    assert_eq!(
        recording.addresses_with("send_intro"),
        std::slice::from_ref(&address)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_starts_with_the_bundle_of_the_node_the_intro_is_sent_to() {
    let (_bundle_node, bundle_address) = NodeProcess::identities_and_mailboxes();
    let (_records_node, records_address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&bundle_address).await,
        Contact::published_at(&bundle_address).await,
    );
    // The first intro node answers the directory with Bob's records and holds
    // no bundle of his; the second holds both.
    publish_records_at(&bob.profile, &bob.account_id, &records_address).await;
    let recording = Recording::new();
    let mut alice_device =
        Device::start(&alice, recording.clone(), &roles_of(&bundle_address)).await;
    let card = ContactCard::new(
        &bob.account_id,
        &[
            dead_address(1),
            records_address.clone(),
            bundle_address.clone(),
        ],
    )
    .unwrap();
    recording.clear();

    let report = alice_device.send(&card, b"hello").await;

    assert_eq!(report.devices(), &[(bob.device, Delivery::Intro)]);
    let steps: Vec<(String, &str)> = recording
        .events()
        .into_iter()
        .filter(|event| ["fetch_bundle", "send_intro"].contains(&event.what))
        .map(|event| (event.address, event.what))
        .collect();
    assert!(
        steps.ends_with(&[
            (bundle_address.clone(), "fetch_bundle"),
            (bundle_address.clone(), "send_intro"),
        ]),
        "the bundle was fetched at the node the intro went to, just before it: {steps:?}"
    );
    assert_eq!(
        recording.addresses_with("send_intro"),
        [bundle_address],
        "the node that held no bundle took no intro"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_split_card_takes_the_intro_at_the_intro_node_and_the_reply_by_put_at_the_mailbox_node() {
    let (_mailbox_node, mailbox_address) = NodeProcess::identities_and_mailboxes();
    let (_intro_node, intro_address) = NodeProcess::identities_and_mailboxes();
    let (_own_node, own_address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&intro_address).await,
        Contact::published_at(&intro_address).await,
    );
    // Bob: the mailbox at one node (card[0]), the bundle and the intro queue at
    // another (card[1]). Alice sends from a third node outside his card, so her
    // own mailbox node sees no class N request.
    let bob_roles = NodeRoles::choose(&[mailbox_address.clone(), intro_address.clone()]).unwrap();
    let bob_log = Recording::new();
    let mut bob_device = Device::start(&bob, bob_log.clone(), &bob_roles).await;
    assert_eq!(
        bob_device.card.node_addresses().collect::<Vec<_>>(),
        [mailbox_address.as_str(), intro_address.as_str()]
    );
    let card_nodes: Vec<&str> = bob_device.card.node_addresses().collect();
    let alice_roles =
        NodeRoles::choose_for_card(&[own_address.clone(), intro_address.clone()], &card_nodes)
            .unwrap();
    assert_eq!(alice_roles.own(), own_address, "outside Bob's card");
    let alice_log = Recording::new();
    let mut alice_device = Device::start(&alice, alice_log.clone(), &alice_roles).await;
    alice_log.clear();
    bob_log.clear();

    // The first message goes to the intro node.
    let first = alice_device.send(&bob_device.card, b"first").await;
    assert_eq!(first.devices(), &[(bob.device, Delivery::Intro)]);
    assert_eq!(
        alice_log.addresses_with("send_intro"),
        std::slice::from_ref(&intro_address)
    );
    assert!(
        alice_log.whats_at(&mailbox_address).is_empty(),
        "the mailbox node of the card is not asked for a directory, a bundle or an intro"
    );
    assert_eq!(bob_device.next_message().await, b"first");

    // Bob accepts: the grant goes to Alice's intro node (her card[1]).
    let accepted = bob_device.accept(&alice_device.card).await;
    assert_eq!(accepted.devices(), &[(alice.device, Delivery::Intro)]);
    alice_device.next_control().await;

    // Alice holds Bob's grant: the next message goes by Put to his mailbox
    // node, with no ticket asked anywhere.
    alice_log.clear();
    let second = alice_device.send(&bob_device.card, b"second").await;
    assert_eq!(second.devices(), &[(bob.device, Delivery::Put)]);
    assert_eq!(
        alice_log.addresses_with("put"),
        std::slice::from_ref(&mailbox_address)
    );
    assert_eq!(alice_log.addresses_with("send_intro"), Vec::<String>::new());
    assert_eq!(bob_device.next_message().await, b"second");

    // Bob's reply goes by Put to Alice's mailbox node, her own class U node,
    // which no intro and no directory request ever reached. The acknowledgements of "first"
    // (the request Bob accepted, settled when Alice's grant reached him) and of "second",
    // held back for their first delay, go ahead of it there.
    bob_log.clear();
    let reply = bob_device.send(&alice_device.card, b"reply").await;
    assert_eq!(reply.devices(), &[(alice.device, Delivery::Put)]);
    assert_eq!(
        bob_log.addresses_with("put"),
        [
            own_address.clone(),
            own_address.clone(),
            own_address.clone()
        ]
    );
    assert!(
        bob_log.addresses_with("send_intro").is_empty(),
        "no ticket was asked at the mailbox node"
    );
    assert_eq!(alice_device.next_message().await, b"reply");
    for what in alice_log.whats_at(&own_address) {
        assert!(
            ["connect_own", "register", "fetch", "confirm"].contains(&what),
            "the own class U node of the sender saw class N traffic: {what}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn receive_lists_only_nodes_that_hold_its_bundle_and_prekeys() {
    let (_mailbox_node, mailbox_address) = NodeProcess::identities_and_mailboxes();
    let (_intro_node, intro_address) = NodeProcess::identities_and_mailboxes();
    let bob = Contact::published_at(&intro_address).await;
    let messenger = Messenger::new(
        crate::support::connector(),
        &bob.profile,
        Arc::new(SystemClock),
    )
    .unwrap();

    // The intro node holds the bundle and the prekeys: the card lists the
    // mailbox node first and the intro node after it.
    let split = NodeRoles::choose(&[mailbox_address.clone(), intro_address.clone()]).unwrap();
    let card = messenger
        .contact_card(&pigeon_sdk::NetworkId::public(), &split)
        .await
        .unwrap();
    assert_eq!(
        card.node_addresses().collect::<Vec<_>>(),
        [mailbox_address.as_str(), intro_address.as_str()]
    );

    // A node with no bundle of this device is no intro node: no card.
    let swapped = NodeRoles::choose(&[intro_address.clone(), mailbox_address.clone()]).unwrap();
    assert_eq!(
        messenger
            .contact_card(&pigeon_sdk::NetworkId::public(), &swapped)
            .await
            .unwrap_err(),
        SdkError::IntroNodeLacksKeys
    );
    let only_the_empty_node = roles_of(&mailbox_address);
    assert_eq!(
        messenger
            .contact_card(&pigeon_sdk::NetworkId::public(), &only_the_empty_node)
            .await
            .unwrap_err(),
        SdkError::IntroNodeLacksKeys
    );

    // The probe takes nothing: the card of the intro node can be written again
    // and again.
    let single = roles_of(&intro_address);
    assert!(
        messenger
            .contact_card(&pigeon_sdk::NetworkId::public(), &single)
            .await
            .is_ok()
    );
    assert!(
        messenger
            .contact_card(&pigeon_sdk::NetworkId::public(), &single)
            .await
            .is_ok()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_contact_card_spends_no_one_time_prekey() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let bob = Contact::published_at(&address).await;
    let published = 3;
    let messenger = Messenger::new(
        crate::support::connector(),
        &bob.profile,
        Arc::new(SystemClock),
    )
    .unwrap();
    let roles = roles_of(&address);

    // More cards than the pool holds: were each one to take a prekey, the pool
    // would be empty.
    for _ in 0..=published {
        messenger
            .contact_card(&pigeon_sdk::NetworkId::public(), &roles)
            .await
            .unwrap();
    }

    // The pool is counted by taking from it, as a sender would.
    let mut directory = BundleDirectory::at(&address).await;
    let mut left = 0;
    while left <= published {
        let fetched = directory
            .fetch_bundle(*bob.account_id.as_bytes(), bob.device.get())
            .await
            .unwrap();
        if fetched.one_time_prekey.is_none() {
            break;
        }
        left += 1;
    }
    assert_eq!(left, published, "the pool holds what the device published");
}
