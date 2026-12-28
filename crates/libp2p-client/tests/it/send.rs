// SPDX-License-Identifier: AGPL-3.0-only
//! `Messenger::send` and `Messenger::accept` between two real accounts against
//! the real `pigeon-node` binary (ADR 0021 sections
//! 2.5 and 2.7; spec section 4.5). Two accounts made the way F01 makes them
//! (see `grants.rs`), a messenger over each profile, the real directory, the
//! real intro queue and the real mailbox protocol: the cryptography and the
//! node are the product's own. The tests of cards with several nodes (the roles
//! of the card nodes, the refusals of a `Put`) are in `nodes.rs`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{sync::Arc, time::Duration};

use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    ContactCard, InboxOutcome, Messenger, NodeRoles, Receiver,
    error::SdkError,
    messenger::{Delivery, MIN_RECEIVE_POLL_INTERVAL, SendReport},
    port::{DirectoryConnector, NodeConnector},
};

use crate::support::contact::Contact;
use crate::support::username::roles_of;
use crate::support::{
    message, networks::network, node_process::NodeProcess, recording_connector::Recording,
};

mod dead_grant;
pub(crate) mod delivery_ack;
mod identity_change;
mod inbox_first;
mod kept_nodes;
mod list_hold;
pub(crate) mod nodes;
mod pending;
mod refused_ticket;
mod replaced_card;
mod request_ack;
mod request_texts;
mod reseal;
mod seen_message;
mod stored_ack;
mod two_networks;

const WAIT: Duration = Duration::from_secs(30);

/// A device in a test: its messenger, the one receiver of its own mailbox and
/// intro queue, and the card that reaches it.
pub(crate) struct Device<'profile, C: NodeConnector + DirectoryConnector> {
    pub(crate) contact: &'profile Contact,
    pub(crate) messenger: Messenger<'profile, C>,
    pub(crate) inbox: Receiver<'profile, C::Own, C::Outbound>,
    pub(crate) card: ContactCard,
}

impl<'profile, C: NodeConnector + DirectoryConnector + 'profile> Device<'profile, C> {
    /// Publishes the inbox of `contact` at `roles` and writes its card.
    pub(crate) async fn start(contact: &'profile Contact, connector: C, roles: &NodeRoles) -> Self {
        Self::start_with_clock(contact, connector, roles, Arc::new(SystemClock)).await
    }

    /// As [`Device::start`], with a messenger that reads the time from `clock`.
    pub(crate) async fn start_with_clock(
        contact: &'profile Contact,
        connector: C,
        roles: &NodeRoles,
        clock: Arc<dyn pigeon_crypto::clock::Clock>,
    ) -> Self {
        let messenger = Messenger::new(connector, &contact.profile, clock).unwrap();
        let inbox = messenger.publish_inbox(&network(), roles).await.unwrap();
        let card = messenger
            .contact_card(&pigeon_sdk::NetworkId::public(), roles)
            .await
            .unwrap();
        Self {
            contact,
            messenger,
            inbox,
            card,
        }
    }

    pub(crate) async fn send(&mut self, to: &ContactCard, text: &[u8]) -> SendReport {
        self.messenger
            .send(&mut self.inbox, to, &network(), text)
            .await
            .unwrap()
    }

    pub(crate) async fn accept(&mut self, to: &ContactCard) -> SendReport {
        self.messenger
            .accept(&mut self.inbox, to, &network())
            .await
            .unwrap()
            .into_reply()
            .unwrap()
    }

    /// The next message, skipping control messages.
    pub(crate) async fn next_message(&mut self) -> Vec<u8> {
        let outcome = self.next_outcome().await;
        message(&self.contact.profile, outcome).to_vec()
    }

    /// The next outcome that is not a control message.
    async fn next_outcome(&mut self) -> InboxOutcome {
        loop {
            match self
                .inbox
                .receive(WAIT, MIN_RECEIVE_POLL_INTERVAL)
                .await
                .unwrap()
            {
                InboxOutcome::Control => {}
                other => return other,
            }
        }
    }

    /// Waits until a control message (a grant-only message) was read.
    pub(crate) async fn next_control(&mut self) {
        loop {
            if matches!(
                self.inbox
                    .receive(WAIT, MIN_RECEIVE_POLL_INTERVAL)
                    .await
                    .unwrap(),
                InboxOutcome::Control
            ) {
                return;
            }
        }
    }

    /// How many write grants this device holds.
    pub(crate) fn grants_held(&self) -> usize {
        self.contact
            .profile
            .received_grants_for_test()
            .unwrap()
            .len()
    }
}

/// Alice sent a first message to Bob (through his intro queue, no grant exists
/// yet) and Bob, who read it, accepted her: Alice holds the grant of Bob's
/// mailbox. Returns the id of that first message, the request Bob accepted.
pub(crate) async fn bob_has_granted_alice<'a, 'b, A, B>(
    alice: &mut Device<'a, A>,
    bob: &mut Device<'b, B>,
) -> pigeon_sdk::MessageId
where
    A: NodeConnector + DirectoryConnector + 'a,
    B: NodeConnector + DirectoryConnector + 'b,
{
    let first = alice.send(&bob.card, b"first").await;
    assert_eq!(first.devices(), &[(bob.contact.device, Delivery::Intro)]);
    assert_eq!(bob.next_message().await, b"first");
    let accepted = bob.accept(&alice.card).await;
    assert!(accepted.taken_for_every_device());
    alice.next_control().await;
    assert_eq!(alice.grants_held(), 1);
    first.copies()[0].id
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_gave_no_grant_gets_the_message_in_its_intro_queue_and_reads_it() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let mut alice_device = Device::start(&alice, crate::support::connector(), &roles).await;
    let mut bob_device = Device::start(&bob, crate::support::connector(), &roles).await;

    let report = alice_device.send(&bob_device.card, b"hello bob").await;

    assert_eq!(report.devices(), &[(bob.device, Delivery::Intro)]);
    assert_eq!(bob_device.next_message().await, b"hello bob");
    assert!(
        alice.profile.is_correspondent(&bob.account_id).unwrap(),
        "the recipient became an accepted correspondent before anything was sealed"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_card_for_an_account_its_node_does_not_serve_sends_nothing() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (_other_node, other_address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let mut alice_device =
        Device::start(&alice, crate::support::connector(), &roles_of(&address)).await;
    // The card names bob's account and a node that holds none of his records.
    let misleading =
        ContactCard::new(&bob.account_id, std::slice::from_ref(&other_address)).unwrap();

    let sent = alice_device
        .messenger
        .send(
            &mut alice_device.inbox,
            &misleading,
            &network(),
            b"never sent",
        )
        .await;

    assert!(
        sent.is_err(),
        "a node that serves no records of the claimed account"
    );
    assert!(
        !alice.profile.is_correspondent(&bob.account_id).unwrap(),
        "nothing was sealed, so the claimed account was never added"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn after_the_recipient_accepts_the_sender_writes_with_put_to_the_granted_mailbox() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let mut alice_device = Device::start(&alice, crate::support::connector(), &roles).await;
    let mut bob_device = Device::start(&bob, crate::support::connector(), &roles).await;
    bob_has_granted_alice(&mut alice_device, &mut bob_device).await;

    let second = alice_device.send(&bob_device.card, b"second").await;

    assert_eq!(second.devices(), &[(bob.device, Delivery::Put)]);
    assert_eq!(bob_device.next_message().await, b"second");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_first_send_adds_the_recipient_to_accepted_correspondents_before_the_grant_is_sealed() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let mut alice_device = Device::start(&alice, crate::support::connector(), &roles).await;
    let mut bob_device = Device::start(&bob, crate::support::connector(), &roles).await;
    alice_device.send(&bob_device.card, b"first").await;
    assert_eq!(bob_device.next_message().await, b"first");
    assert!(
        !bob.profile.is_correspondent(&alice.account_id).unwrap(),
        "Bob has not accepted Alice: she wrote first"
    );
    assert_eq!(alice_device.grants_held(), 0);

    // Bob answers with a plain send, no `accept` before it. The send adds Alice
    // as a correspondent first, so the grant of his mailbox goes with the text
    // (ADR 0021 section 2.5): were the set written after the seal, the text
    // would carry none and Alice would hold none.
    let reply = bob_device.send(&alice_device.card, b"reply").await;

    assert!(reply.taken_for_every_device());
    assert!(bob.profile.is_correspondent(&alice.account_id).unwrap());
    assert_eq!(alice_device.next_message().await, b"reply");
    assert_eq!(
        alice_device.grants_held(),
        1,
        "the first reply of an answered stranger carries the grant"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_acceptance_with_no_intro_ticket_waits_and_the_next_one_delivers_the_grant_once() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let mut alice_device = Device::start(&alice, crate::support::connector(), &roles).await;
    let recording = Recording::new();
    let mut bob_device = Device::start(&bob, recording.clone(), &roles).await;
    alice_device.send(&bob_device.card, b"first").await;
    assert_eq!(bob_device.next_message().await, b"first");

    // The node gives no intro ticket: the grant-only message waits in the outbox.
    recording.refuse_every_intro();
    let accepted = bob_device
        .messenger
        .accept(&mut bob_device.inbox, &alice_device.card, &network())
        .await
        .unwrap();

    assert_eq!(
        accepted.reply().unwrap().devices(),
        &[(alice.device, Delivery::Queued)],
        "the reply waits: it is not told as not made"
    );
    assert_eq!(
        alice_device.grants_held(),
        0,
        "no grant was delivered, so none was stored"
    );

    // The waiting message goes ahead of the new one: the same call delivers
    // both once the node takes tickets again, and Alice stores the grant once.
    recording.pass_intros();
    let delivered = bob_device.accept(&alice_device.card).await;
    assert_eq!(delivered.devices(), &[(alice.device, Delivery::Intro)]);
    alice_device.next_control().await;
    assert_eq!(alice_device.grants_held(), 1);
    alice_device.next_control().await;
    assert_eq!(alice_device.grants_held(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_receiver_of_another_profile_is_refused_before_anything_is_sent() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let alice_device = Device::start(&alice, crate::support::connector(), &roles).await;
    let mut bob_device = Device::start(&bob, crate::support::connector(), &roles).await;

    let refused = alice_device
        .messenger
        .send(
            &mut bob_device.inbox,
            &bob_device.card,
            &network(),
            b"never sent",
        )
        .await;

    assert_eq!(refused.unwrap_err(), SdkError::ReceiverOfAnotherProfile);
    assert!(
        !alice.profile.is_correspondent(&bob.account_id).unwrap(),
        "nothing was resolved or sealed"
    );
}

// The sender the receiver names (ADR 0002 section 2.10, R7 receive side): only
// after a list fetch of this open of the profile, the one a send makes or
// `Messenger::confirm_senders` alone.

#[tokio::test(flavor = "multi_thread")]
async fn a_confirmed_sender_that_was_not_accepted_has_its_text_with_its_request() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let mut alice_device = Device::start(&alice, crate::support::connector(), &roles).await;
    let mut bob_device = Device::start(&bob, crate::support::connector(), &roles).await;
    alice_device.send(&bob_device.card, b"hello bob").await;

    let confirmed = bob_device
        .messenger
        .confirm_senders(&pigeon_sdk::NetworkId::public(), &alice_device.card)
        .await
        .unwrap();
    let outcome = bob_device.next_outcome().await;

    assert_eq!(confirmed, alice.account_id, "the account the node proved");
    let InboxOutcome::MessageRequest { account } = outcome else {
        panic!("a list that names the device accepts nobody: the message is a request");
    };
    assert_eq!(account, alice.account_id);
    let text = message(&bob.profile, InboxOutcome::MessageRequest { account });
    assert_eq!(text.as_slice(), b"hello bob");
    assert!(
        !bob.profile.is_correspondent(&alice.account_id).unwrap(),
        "confirming a sender accepts no correspondent"
    );
    assert!(
        alice_device.inbox.poll().await.unwrap().is_none(),
        "confirming a sender sends nothing"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_receiver_names_the_sender_it_accepted_once_its_open_fetched_the_senders_list() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let mut alice_device = Device::start(&alice, crate::support::connector(), &roles).await;
    let mut bob_device = Device::start(&bob, crate::support::connector(), &roles).await;
    bob_device
        .messenger
        .add_contact(&pigeon_sdk::NetworkId::public(), &alice_device.card)
        .await
        .unwrap();
    alice_device.send(&bob_device.card, b"hello bob").await;

    let outcome = bob_device.next_outcome().await;

    let InboxOutcome::Message(text, sender) = outcome else {
        panic!("the open fetched the list of an accepted contact: the message names its sender");
    };
    assert_eq!(text.as_slice(), b"hello bob");
    assert_eq!(sender.account_id(), alice.account_id);
    assert_eq!(sender.device_id(), alice.device);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_of_an_account_that_was_not_accepted_comes_out_as_a_request_with_its_text() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let mut alice_device = Device::start(&alice, crate::support::connector(), &roles).await;
    let mut bob_device = Device::start(&bob, crate::support::connector(), &roles).await;
    alice_device.send(&bob_device.card, b"hello bob").await;

    let outcome = bob_device.next_outcome().await;

    let InboxOutcome::MessageRequest { account } = outcome else {
        panic!("Bob never accepted Alice: her message is a request and names no device");
    };
    assert_eq!(account, alice.account_id);
    let text = message(&bob.profile, InboxOutcome::MessageRequest { account });
    assert_eq!(text.as_slice(), b"hello bob");
}
