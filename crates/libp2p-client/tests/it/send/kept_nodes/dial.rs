// SPDX-License-Identifier: AGPL-3.0-only
//! A kept node is dialled as an address that someone else wrote, at every dial after the profile
//! is opened again (ADR 0021 section 2.16.1, item 4; threat model section 2.1): one that resolves
//! to loopback or to the local network is refused by the dial filter before a socket opens, even
//! when it answered the add. When it names the one node that the person typed, the dial goes to
//! the typed address, and what is kept is still the address of the card. The node is a real
//! `pigeon-node` and the connector is the product's.

use std::sync::Arc;

use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    ContactCard, KeptNodesChange, MessagingTarget, Messenger, TargetProvenance,
    error::{SdkError, TransportError},
    messenger::Delivery,
    node_address::{ConnectFailure, ThirdPartyAddresses, TypedNodes},
    port::{DirectoryConnector, NodeConnector},
};

use super::roles_of;
use crate::{
    send::Device,
    support::{self, contact::Contact, node_process::NodeProcess, recording_connector::Recording},
};

/// The connector of the day of the add, when `written` led to the node at `node`: every other
/// address is dialled as it stands.
struct LeadingTo {
    written: String,
    node: String,
    connector: Libp2pConnector,
}

impl LeadingTo {
    fn address<'a>(&'a self, address: &'a str) -> &'a str {
        if address == self.written {
            &self.node
        } else {
            address
        }
    }
}

impl NodeConnector for LeadingTo {
    type Own = <Libp2pConnector as NodeConnector>::Own;
    type Outbound = <Libp2pConnector as NodeConnector>::Outbound;

    async fn connect_own(
        &self,
        network: &pigeon_sdk::NetworkId,
        address: &str,
    ) -> Result<Self::Own, TransportError> {
        self.connector
            .connect_own(network, self.address(address))
            .await
    }

    async fn connect_outbound(
        &self,
        entry: pigeon_sdk::port::NetworkEntry<'_>,
        address: &str,
    ) -> Result<Self::Outbound, TransportError> {
        self.connector
            .connect_outbound(entry, self.address(address))
            .await
    }
}

impl DirectoryConnector for LeadingTo {
    type Node = <Libp2pConnector as DirectoryConnector>::Node;

    async fn connect_directory(
        &self,
        entry: pigeon_sdk::port::NetworkEntry<'_>,
        address: &str,
    ) -> Result<Self::Node, TransportError> {
        self.connector
            .connect_directory(entry, self.address(address))
            .await
    }
}

/// The connector of a person who typed the node at `address` and no other one.
fn typing_only(address: &str) -> Libp2pConnector {
    Libp2pConnector::new(TypedNodes::new([address]), ThirdPartyAddresses::PublicOnly)
}

/// Alice, who uses the node at `own_node` and added Bob by a card that names his node, at `node`,
/// as `written`, after her next start.
async fn alice_keeping(own_node: &str, written: &str, node: &str, bob: &Contact) -> Contact {
    let alice = Contact::published_at(own_node).await;
    let connector = LeadingTo {
        written: written.to_owned(),
        node: node.to_owned(),
        connector: support::connector(),
    };
    let card = ContactCard::new(&bob.account_id, &[written.to_owned()]).unwrap();
    Messenger::new(connector, &alice.profile, Arc::new(SystemClock))
        .unwrap()
        .add_contact(&pigeon_sdk::NetworkId::public(), &card)
        .await
        .unwrap();
    alice.reopen()
}

/// The target Alice's profile makes of Bob, at the node kept with him. Her own node, at `own_node`,
/// runs: a target that named it would be reached.
fn kept_target<C: NodeConnector + DirectoryConnector>(
    messenger: &Messenger<'_, C>,
    bob: &Contact,
    own_node: &str,
) -> MessagingTarget {
    let target = messenger
        .target_of_contact(&bob.account_id, &roles_of(own_node))
        .unwrap();
    assert_eq!(target.provenance(), TargetProvenance::KeptNodes);
    target
}

#[tokio::test(flavor = "multi_thread")]
async fn a_kept_name_at_loopback_or_a_kept_lan_address_is_refused_after_a_reopen() {
    let (_alices_node, own_node) = NodeProcess::busy_identities_and_mailboxes();
    let (_bobs_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let bob = Contact::published_at(&address).await;
    let tail = address.strip_prefix("/ip4/127.0.0.1/").unwrap();

    for written in [
        format!("/dns/localhost/{tail}"),
        format!("/ip4/192.168.1.1/{tail}"),
    ] {
        let alice = alice_keeping(&own_node, &written, &address, &bob).await;
        let messenger = Messenger::new(
            typing_only(&own_node),
            &alice.profile,
            Arc::new(SystemClock),
        )
        .unwrap();
        let target = kept_target(&messenger, &bob, &own_node);

        let refused = messenger
            .confirm_senders(&pigeon_sdk::NetworkId::public(), &target)
            .await;

        let Err(SdkError::Transport(error)) = refused else {
            panic!("{written}: a dial the filter refuses fails: {refused:?}");
        };
        assert_eq!(
            ConnectFailure::of(&error),
            Some(ConnectFailure::DestinationRefused),
            "{written}: {error:?}"
        );
    }
}

/// The control: the filter judges who wrote the address, so the same kept name is dialled when the
/// person typed it on this device.
#[tokio::test(flavor = "multi_thread")]
async fn a_kept_name_at_loopback_that_the_person_typed_is_reached_after_a_reopen() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let bob = Contact::published_at(&address).await;
    let tail = address.strip_prefix("/ip4/127.0.0.1/").unwrap();
    let written = format!("/dns/localhost/{tail}");
    let alice = alice_keeping(&address, &written, &address, &bob).await;
    let messenger =
        Messenger::new(typing_only(&written), &alice.profile, Arc::new(SystemClock)).unwrap();
    let target = kept_target(&messenger, &bob, &address);

    let confirmed = messenger
        .confirm_senders(&pigeon_sdk::NetworkId::public(), &target)
        .await
        .unwrap();

    assert_eq!(confirmed, bob.account_id);
}

/// The typed address answers the add and every later dial, and is written nowhere: each dial is
/// asked at the address of the card and decided again.
#[tokio::test(flavor = "multi_thread")]
async fn a_kept_node_is_the_address_of_the_card_also_when_the_typed_address_answered() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let written = address.replacen("/ip4/127.0.0.1/", "/dns/localhost/", 1);
    let bob = Contact::published_at(&address).await;
    let alice = Contact::published_at(&address).await;
    let recording = Recording::new();
    let messenger =
        Messenger::new(recording.clone(), &alice.profile, Arc::new(SystemClock)).unwrap();
    let card = ContactCard::new(&bob.account_id, std::slice::from_ref(&written)).unwrap();
    let added = messenger
        .add_contact(&pigeon_sdk::NetworkId::public(), &card)
        .await
        .unwrap();
    assert_eq!(added.kept_nodes(), KeptNodesChange::Stored);
    recording.clear();

    let target = kept_target(&messenger, &bob, &address);
    let confirmed = messenger
        .confirm_senders(&pigeon_sdk::NetworkId::public(), &target)
        .await
        .unwrap();

    assert_eq!(confirmed, bob.account_id);
    assert_eq!(recording.directory_dials(), [written]);
}

/// The card of each names the node as its owner typed it, which the dial filter of the other
/// refuses, and so does each write grant.
#[tokio::test(flavor = "multi_thread")]
async fn two_people_who_typed_two_spellings_of_one_node_add_each_other_and_write_both_ways() {
    let (_node, by_ip) = NodeProcess::busy_identities_and_mailboxes();
    let by_name = by_ip.replacen("/ip4/127.0.0.1/", "/dns/localhost/", 1);
    assert_ne!(by_name, by_ip);
    let (alice, bob) = (
        Contact::published_at(&by_ip).await,
        Contact::published_at(&by_ip).await,
    );
    let mut alice = Device::start(&alice, typing_only(&by_ip), &roles_of(&by_ip)).await;
    let mut bob = Device::start(&bob, typing_only(&by_name), &roles_of(&by_name)).await;

    alice
        .messenger
        .add_contact(&pigeon_sdk::NetworkId::public(), &bob.card)
        .await
        .unwrap();
    bob.messenger
        .add_contact(&pigeon_sdk::NetworkId::public(), &alice.card)
        .await
        .unwrap();
    let first = alice.send(&bob.card, b"first").await;
    assert_eq!(first.devices(), &[(bob.contact.device, Delivery::Intro)]);
    assert_eq!(bob.next_message().await, b"first");
    assert!(bob.accept(&alice.card).await.taken_for_every_device());
    // The acknowledgement of the first text may arrive before the grant.
    while alice.grants_held() == 0 {
        alice.next_control().await;
    }
    let to_bob = alice.send(&bob.card, b"to the name").await;
    let to_alice = bob.send(&alice.card, b"to the address").await;

    assert_eq!(to_bob.devices(), &[(bob.contact.device, Delivery::Put)]);
    assert_eq!(to_alice.devices(), &[(alice.contact.device, Delivery::Put)]);
    assert_eq!(bob.next_message().await, b"to the name");
    assert_eq!(alice.next_message().await, b"to the address");
}
