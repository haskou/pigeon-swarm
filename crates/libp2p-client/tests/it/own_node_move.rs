// SPDX-License-Identifier: AGPL-3.0-only
//! An account that reaches its node at another address (ADR 0021 sections 2.3,
//! 2.5.1 and 2.5.3), against the real `pigeon-node` binary: a relay in front of
//! the node is the second address, so the handshake proves the same peer id at
//! both. No card is exchanged after the move; the grant a contact holds decides
//! where its text goes.

#![expect(
    clippy::unwrap_used,
    reason = "a test: a failure stops it, and the setting for tests does not reach its helpers"
)]

use std::sync::Arc;

use libp2p::Multiaddr;
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_libp2p_client::{
    Libp2pConnector,
    libp2p_node::{ClassN, ClassU, Libp2pNode},
};
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{Messenger, Receiver, messenger::Delivery};

use crate::relay::Relay;
use crate::support::{
    self, contact::Contact, control_of, networks::network, node_process::NodeProcess, text_of,
    type_node, username::roles_of,
};

type Inbox<'profile> = Receiver<'profile, Libp2pNode<ClassU>, Libp2pNode<ClassN>>;

fn messenger(party: &Contact) -> Messenger<'_, Libp2pConnector> {
    Messenger::new(support::connector(), &party.profile, Arc::new(SystemClock)).unwrap()
}

/// The registration version and the public write key of the mailbox of `party`.
fn version_and_key(party: &Contact) -> (u64, [u8; 33]) {
    let mailbox = party.profile.mailbox_for_test(&network()).unwrap().unwrap();
    let key = MailboxWriteKey::public_key(mailbox.write_key()).unwrap();
    (mailbox.registration_version(), key.serialize())
}

/// The node that the one grant `party` holds names.
fn held_node(party: &Contact) -> Vec<u8> {
    let held = party.profile.received_grants_for_test().unwrap();
    let [(_, grant)] = held.as_slice() else {
        panic!("one grant is held");
    };
    grant.node().as_bytes().to_vec()
}

/// `address` as a grant carries it.
fn node_bytes(address: &str) -> Vec<u8> {
    address.parse::<Multiaddr>().unwrap().to_vec()
}

/// `sender` writes `text` to the held contact `to`, from the node at `address`.
/// How it went to the one device of the contact.
async fn write_to<'profile>(
    sender: &Messenger<'profile, Libp2pConnector>,
    inbox: &mut Inbox<'profile>,
    to: &Contact,
    address: &str,
    text: &[u8],
) -> Delivery {
    let target = sender
        .target_of_contact(&to.account_id, &roles_of(address))
        .unwrap();
    let report = sender.send(inbox, &target, &network(), text).await.unwrap();
    report.devices()[0].1.clone()
}

/// An account that opened its inbox at `opened_at` and a contact on the node
/// `direct`: each added the other's card and holds a grant of the other.
struct People {
    owner: Contact,
    contact: Contact,
}

impl People {
    async fn published_at(direct: &str) -> Self {
        Self {
            owner: Contact::published_at(direct).await,
            contact: Contact::published_at(direct).await,
        }
    }

    /// The two messengers with their inboxes. The owner wrote one text and the
    /// contact answered it with its grant, so each names the node of the other.
    async fn acquainted<'people>(
        &'people self,
        opened_at: &str,
        direct: &str,
    ) -> [(Messenger<'people, Libp2pConnector>, Inbox<'people>); 2] {
        let (owner, contact) = (messenger(&self.owner), messenger(&self.contact));
        let own_roles = roles_of(opened_at);
        let mut own_inbox = owner.publish_inbox(&network(), &own_roles).await.unwrap();
        let contact_roles = roles_of(direct);
        let mut contact_inbox = contact
            .publish_inbox(&network(), &contact_roles)
            .await
            .unwrap();
        let card = contact
            .contact_card(&pigeon_sdk::NetworkId::public(), &contact_roles)
            .await
            .unwrap();
        owner
            .add_contact(&pigeon_sdk::NetworkId::public(), &card)
            .await
            .unwrap();
        // The card names the address that lives on, so only the grant names `opened_at`: the
        // records of the owner are asked at the node of the card.
        let card = owner
            .contact_card(&pigeon_sdk::NetworkId::public(), &contact_roles)
            .await
            .unwrap();
        contact
            .add_contact(&pigeon_sdk::NetworkId::public(), &card)
            .await
            .unwrap();
        write_to(&owner, &mut own_inbox, &self.contact, opened_at, b"hello").await;
        assert_eq!(
            text_of(&self.contact.profile, &mut contact_inbox).await,
            b"hello"
        );
        control_of(&mut own_inbox).await;
        assert_eq!(version_and_key(&self.owner).0, 1);
        assert_eq!(held_node(&self.owner), node_bytes(direct));
        assert_eq!(held_node(&self.contact), node_bytes(opened_at));
        [(owner, own_inbox), (contact, contact_inbox)]
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_that_moves_to_a_relay_address_of_its_node_keeps_its_version_and_gets_the_text_of_a_held_contact()
 {
    let (_node, direct) = NodeProcess::busy_identities_and_mailboxes();
    let relay = Relay::in_front_of(&direct);
    type_node(relay.address());
    let people = People::published_at(&direct).await;
    let [(owner, own_inbox), (contact, mut contact_inbox)] =
        people.acquainted(&direct, &direct).await;
    let first = version_and_key(&people.owner);
    drop(own_inbox);

    for (address, text) in [
        (relay.address(), b"at the relay"),
        (direct.as_str(), b"at the node."),
    ] {
        let mut own_inbox = owner
            .publish_inbox(&network(), &roles_of(address))
            .await
            .unwrap();

        assert_eq!(version_and_key(&people.owner), first, "{address}");
        let sent = write_to(&contact, &mut contact_inbox, &people.owner, &direct, text).await;
        assert_eq!(sent, Delivery::Put, "{address}");
        assert_eq!(text_of(&people.owner.profile, &mut own_inbox).await, text);
    }
}

/// The contact holds a grant at the relay address, and the relay is gone: only the message
/// of the owner gives it one that answers.
#[tokio::test(flavor = "multi_thread")]
async fn a_contact_that_held_the_dead_relay_address_is_told_and_its_text_arrives() {
    let (_node, direct) = NodeProcess::busy_identities_and_mailboxes();
    let relay = Relay::in_front_of(&direct);
    type_node(relay.address());
    let people = People::published_at(&direct).await;
    let [(owner, own_inbox), (contact, mut contact_inbox)] =
        people.acquainted(relay.address(), &direct).await;
    let first = version_and_key(&people.owner);
    let relay_address = node_bytes(relay.address());
    drop((own_inbox, relay));

    let mut own_inbox = owner
        .publish_inbox(&network(), &roles_of(&direct))
        .await
        .unwrap();
    assert_eq!(held_node(&people.contact), relay_address);
    // An answer of before the move can be the first control message in the queue.
    while held_node(&people.contact) == relay_address {
        control_of(&mut contact_inbox).await;
    }
    assert_eq!(held_node(&people.contact), node_bytes(&direct));
    let sent = write_to(
        &contact,
        &mut contact_inbox,
        &people.owner,
        &direct,
        b"still here",
    )
    .await;

    assert_eq!(version_and_key(&people.owner), first);
    assert_eq!(sent, Delivery::Put);
    assert_eq!(
        text_of(&people.owner.profile, &mut own_inbox).await,
        b"still here"
    );
}
