// SPDX-License-Identifier: AGPL-3.0-only
//! A kept node is dialled as an address that someone else wrote, at every dial after the profile
//! is opened again (ADR 0021 section 2.16.1, item 4; threat model section 2.1): one that resolves
//! to loopback or to the local network is refused by the dial filter before a socket opens, even
//! when it answered the add. The node is a real `pigeon-node` and the connector is the product's.

use std::sync::Arc;

use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    ContactCard, MessagingTarget, Messenger, TargetProvenance,
    error::{SdkError, TransportError},
    node_address::{ConnectFailure, ThirdPartyAddresses, TypedNodes},
    port::{DirectoryConnector, NodeConnector},
};

use super::roles_of;
use crate::support::{self, contact::Contact, node_process::NodeProcess};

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

    async fn connect_own(&self, address: &str) -> Result<Self::Own, TransportError> {
        self.connector.connect_own(self.address(address)).await
    }

    async fn connect_outbound(&self, address: &str) -> Result<Self::Outbound, TransportError> {
        self.connector.connect_outbound(self.address(address)).await
    }
}

impl DirectoryConnector for LeadingTo {
    type Node = <Libp2pConnector as DirectoryConnector>::Node;

    async fn connect_directory(&self, address: &str) -> Result<Self::Node, TransportError> {
        self.connector
            .connect_directory(self.address(address))
            .await
    }
}

/// Alice, who added Bob by a card that names his node as `written`, after her next start.
async fn alice_keeping(written: &str, node: &str, bob: &Contact) -> Contact {
    let alice = Contact::published_at(node).await;
    let connector = LeadingTo {
        written: written.to_owned(),
        node: node.to_owned(),
        connector: support::connector(),
    };
    let card = ContactCard::new(&bob.account_id, &[written.to_owned()]).unwrap();
    Messenger::new(connector, &alice.profile, Arc::new(SystemClock))
        .unwrap()
        .add_contact(&card)
        .await
        .unwrap();
    alice.reopen()
}

/// The target Alice's profile makes of Bob, at the node kept with him. Her own node, at `own_node`,
/// also serves his records: a target that named it would be reached.
fn kept_target(
    messenger: &Messenger<'_, Libp2pConnector>,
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
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let bob = Contact::published_at(&address).await;
    let tail = address.strip_prefix("/ip4/127.0.0.1/").unwrap();

    for written in [
        format!("/dns/localhost/{tail}"),
        format!("/ip4/192.168.1.1/{tail}"),
    ] {
        let alice = alice_keeping(&written, &address, &bob).await;
        // The connector of the next start: the person typed the node by its loopback address only.
        let messenger =
            Messenger::new(support::connector(), &alice.profile, Arc::new(SystemClock)).unwrap();
        let target = kept_target(&messenger, &bob, &address);

        let refused = messenger.confirm_senders(&target).await;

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
    let alice = alice_keeping(&written, &address, &bob).await;
    let typing_the_name = Libp2pConnector::new(
        TypedNodes::new([written.as_str()]),
        ThirdPartyAddresses::PublicOnly,
    );
    let messenger = Messenger::new(typing_the_name, &alice.profile, Arc::new(SystemClock)).unwrap();
    let target = kept_target(&messenger, &bob, &address);

    let confirmed = messenger.confirm_senders(&target).await.unwrap();

    assert_eq!(confirmed, bob.account_id);
}
