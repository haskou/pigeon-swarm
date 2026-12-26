// SPDX-License-Identifier: AGPL-3.0-only
//! A contact added by its card is reached at the nodes of that card after the profile is closed
//! and opened again, before and after it answered (ADR 0021 section 2.16.1, item 4). Alice and Bob
//! use two real `pigeon-node` binaries that share nothing: Alice's node holds no record of Bob, so
//! only the nodes kept with the contact lead to him.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_core::handle_publication::PublicationState;
use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_sdk::{
    Handle, InboxOutcome, OutgoingText, ReceiverId,
    messenger::{Delivery, MIN_RECEIVE_POLL_INTERVAL, SendReport},
};

use crate::support::{
    networks::network,
    node_process::NodeProcess,
    username::{
        Account, Person, WAIT, assert_stored_under, found_and_withdrawn, publish, roles_of,
        suffix_of,
    },
};

mod dial;

/// Alice's device: a published account whose handle a test closes and opens again.
struct Reader {
    account: Account,
    address: String,
    handle: Handle,
    receiver: ReceiverId,
}

impl Reader {
    /// A new account at the node at `address`, with its inbox published there.
    async fn start(address: &str) -> Self {
        let account = Account::published_at(address).await;
        let handle = account.spawn_handle().await;
        let receiver = inbox_at(&handle, address).await;
        Self {
            account,
            address: address.to_owned(),
            handle,
            receiver,
        }
    }

    /// The next start of the application: only the profile file survives.
    async fn reopen(self) -> Self {
        self.handle.close().await.unwrap();
        let handle = self.account.spawn_handle().await;
        let receiver = inbox_at(&handle, &self.address).await;
        Self {
            handle,
            receiver,
            ..self
        }
    }

    /// Sends `text` to the target the profile makes of the held contact `to`.
    async fn send_to_contact(&self, to: &Person, text: &[u8]) -> SendReport {
        let roles = roles_of(&self.address);
        let target = self.handle.target_of_contact(&to.id, &roles).await.unwrap();
        let text = OutgoingText::new(text.to_vec()).unwrap();
        self.handle
            .send(self.receiver, &target, &network(), text)
            .await
            .unwrap()
    }

    /// Waits until a control message (a grant-only message) was read.
    async fn next_control(&self) {
        while !matches!(
            self.handle
                .receive(self.receiver, WAIT, MIN_RECEIVE_POLL_INTERVAL)
                .await
                .unwrap(),
            InboxOutcome::Control
        ) {}
    }
}

async fn inbox_at(handle: &Handle, address: &str) -> ReceiverId {
    handle
        .publish_inbox(&network(), &roles_of(address))
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_first_message_reaches_a_contact_added_by_card_after_a_reopen() {
    let (_alices_node, alices_address) = NodeProcess::busy_identities_and_mailboxes();
    let (_bobs_node, bobs_address) = NodeProcess::busy_identities_and_mailboxes();
    let alice = Reader::start(&alices_address).await;
    let bob = Person::start(&bobs_address).await;
    alice
        .handle
        .add_contact(&pigeon_sdk::NetworkId::public(), &bob.card)
        .await
        .unwrap();

    let alice = alice.reopen().await;
    let sent = alice.send_to_contact(&bob, b"after a restart").await;

    assert!(matches!(sent.devices(), [(_, Delivery::Intro)]), "{sent:?}");
    assert_eq!(bob.next_message().await, b"after a restart");
    alice.handle.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_reaches_a_contact_added_by_card_after_its_grant_and_a_reopen() {
    let (_alices_node, alices_address) = NodeProcess::busy_identities_and_mailboxes();
    let (_bobs_node, bobs_address) = NodeProcess::busy_identities_and_mailboxes();
    let alice = Reader::start(&alices_address).await;
    let bob = Person::start(&bobs_address).await;
    alice
        .handle
        .add_contact(&pigeon_sdk::NetworkId::public(), &bob.card)
        .await
        .unwrap();
    let first = OutgoingText::new(b"first".to_vec()).unwrap();
    alice
        .handle
        .send(alice.receiver, &bob.card, &network(), first)
        .await
        .unwrap();
    assert_eq!(bob.next_message().await, b"first");
    let alices_card = alice
        .handle
        .contact_card(&pigeon_sdk::NetworkId::public(), &roles_of(&alices_address))
        .await
        .unwrap();
    bob.handle
        .accept(bob.receiver, &alices_card, &network())
        .await
        .unwrap();
    alice.next_control().await;

    let alice = alice.reopen().await;
    let sent = alice.send_to_contact(&bob, b"second").await;

    assert!(
        matches!(sent.devices(), [(_, Delivery::Put)]),
        "the grant of Bob names his mailbox: {sent:?}"
    );
    assert_eq!(bob.next_message().await, b"second");
    alice.handle.close().await.unwrap();
}

/// The control: an entry of a username lookup names no node, so nothing is kept with the contact
/// and Alice's own node, which holds no record of Bob, is asked after the reopen.
#[tokio::test(flavor = "multi_thread")]
async fn a_text_to_a_contact_added_by_username_stays_queued_at_a_node_that_does_not_know_it() {
    let (_alices_node, alices_address) = NodeProcess::busy_identities_and_mailboxes();
    let (_bobs_node, bobs_address) = NodeProcess::busy_identities_and_mailboxes();
    let alice = Reader::start(&alices_address).await;
    let bob = Person::start(&bobs_address).await;
    let published = publish(&bob, &bobs_address, "bob", PublicationState::FullHandleOnly)
        .await
        .unwrap();
    assert_stored_under(&published, &[IndexKind::FullHandle]);
    let at_bobs_node = roles_of(&bobs_address);
    let lookup = alice
        .handle
        .find_username(&network(), &at_bobs_node, "bob", suffix_of(&bob.id))
        .await
        .unwrap();
    let (found, _) = found_and_withdrawn(&lookup);
    alice
        .handle
        .add_contact_from_entry(&pigeon_sdk::NetworkId::public(), found[0], &at_bobs_node)
        .await
        .unwrap();

    let alice = alice.reopen().await;
    let sent = alice.send_to_contact(&bob, b"never arrives").await;

    assert!(
        matches!(sent.devices(), [(_, Delivery::Queued)]),
        "{sent:?}"
    );
    alice.handle.close().await.unwrap();
}
