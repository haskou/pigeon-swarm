// SPDX-License-Identifier: AGPL-3.0-only
//! The helpers of the receiver tests on the real node: two published accounts,
//! a device over each, and the raw access to a mailbox that a grantee has (its
//! write key) or its owner (its mailbox key).

use std::{sync::Arc, time::Duration};

use pigeon_core::account::Account;
use pigeon_crypto::clock::Clock;
use pigeon_crypto::{
    identity::IdentityPublicKey, identity_records::AccountKeys, registration_id::RegistrationId,
};
use pigeon_libp2p_client::libp2p_node::{ClassN, Libp2pNode};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::mailbox_id::MailboxId;
use pigeon_sdk::{
    ContactCard, InboxOutcome, Messenger, NodeRoles, Profile, PublishRequest, Receiver,
    error::TransportError,
    messenger::{Delivery, MIN_RECEIVE_POLL_INTERVAL, SendReport},
    port::{DirectoryConnector, NodeConnector, OwnIntroQueue},
};

use crate::support::networks::network;
pub use crate::support::username::roles_of;
use crate::support::{self, TestSender, displayed_seed::confirm_new_identity, message};

const NETWORK: &[u8] = b"public";
const PASSWORD: &str = "receiver confirm test password";
/// How long a test waits for a message that was sent.
pub const WAIT: Duration = Duration::from_secs(30);

/// One account's first device: its profile, published at the node.
pub struct Contact {
    pub profile: Profile,
    pub account_id: pigeon_sdk::AccountId,
    /// The public keys of the account in the form the lower crates take.
    pub keys: AccountKeys,
    pub device: pigeon_sdk::DeviceId,
    /// The identity key the account's messages name in their clear header.
    pub identity: IdentityPublicKey,
    _directory: tempfile::TempDir,
}

impl Contact {
    /// A new account created and published at `address` the way F01 does, then
    /// reopened with its password alone.
    pub async fn published_at(address: &str) -> Self {
        let (confirmed, seed) = confirm_new_identity();
        let account =
            Account::from_seed_bytes(seed.canonical.as_bytes(), RegistrationId::generate())
                .unwrap();
        let identity_key = account.identity().unwrap().public_key().unwrap();
        let keys = account.keys().unwrap().clone();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let mut identity = confirmed
            .open_profile_in(
                &path,
                PASSWORD.as_bytes(),
                &support::test_cost_environment(),
            )
            .unwrap();
        identity
            .publish(
                &crate::support::connector(),
                &PublishRequest {
                    node_address: address.to_owned(),
                    networks: vec![NETWORK.to_vec()],
                    one_time_prekeys: 3,
                },
                &SystemClock,
            )
            .await
            .unwrap();
        drop(identity);
        let profile = Profile::open_existing_in(
            &path,
            PASSWORD.as_bytes(),
            &support::test_cost_environment(),
        )
        .unwrap();
        let device = profile.device_id();
        let account_id = profile.device_account().unwrap().account_id().unwrap();
        Self {
            profile,
            account_id,
            keys,
            device,
            identity: identity_key,
            _directory: directory,
        }
    }
}

/// A device in a test: its messenger, the one receiver of its own mailbox and
/// intro queue, and the card that reaches it.
pub struct Device<'profile, C: NodeConnector + DirectoryConnector> {
    pub contact: &'profile Contact,
    pub messenger: Messenger<'profile, C>,
    pub inbox: Receiver<'profile, C::Own, C::Outbound>,
    pub card: ContactCard,
    roles: NodeRoles,
}

impl<'profile, C: NodeConnector + DirectoryConnector> Device<'profile, C>
where
    <C as DirectoryConnector>::Node: 'profile,
{
    /// Publishes the inbox of `contact` at `roles` and writes its card.
    pub async fn start(contact: &'profile Contact, connector: C, roles: &NodeRoles) -> Self {
        Self::start_with_clock(contact, connector, roles, Arc::new(SystemClock)).await
    }

    /// [`Device::start`] on a clock of its own: a device whose clock is wrong.
    pub async fn start_with_clock(
        contact: &'profile Contact,
        connector: C,
        roles: &NodeRoles,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let messenger = Messenger::new(connector, &contact.profile, clock).unwrap();
        let inbox = messenger.publish_inbox(&network(), roles).await.unwrap();
        let card = messenger.contact_card(roles).await.unwrap();
        Self {
            contact,
            messenger,
            inbox,
            card,
            roles: roles.clone(),
        }
    }

    /// The receiver of a start of the application: the same profile, the
    /// receiver made again, so it remembers nothing of the blobs it handled.
    pub async fn restart_receiver(&mut self) {
        self.inbox = self
            .messenger
            .publish_inbox(&network(), &self.roles)
            .await
            .unwrap();
    }

    pub async fn send(&mut self, to: &ContactCard, text: &[u8]) -> SendReport {
        self.messenger
            .send(&mut self.inbox, to, &network(), text)
            .await
            .unwrap()
    }

    pub async fn accept(&mut self, to: &ContactCard) -> SendReport {
        self.messenger
            .accept(&mut self.inbox, to, &network())
            .await
            .unwrap()
            .into_reply()
            .unwrap()
    }

    /// The next message, skipping control messages, and the confirm that tells
    /// the node it was received.
    pub async fn next_message(&mut self) -> Vec<u8> {
        loop {
            match self
                .inbox
                .receive(WAIT, MIN_RECEIVE_POLL_INTERVAL)
                .await
                .unwrap()
            {
                InboxOutcome::Control => {}
                other => {
                    let text = message(&self.contact.profile, other).to_vec();
                    self.inbox.confirm_delivered().await.unwrap();
                    return text;
                }
            }
        }
    }

    /// Waits until a control message (a grant-only message) was read.
    pub async fn next_control(&mut self) {
        loop {
            let outcome = self
                .inbox
                .receive(WAIT, MIN_RECEIVE_POLL_INTERVAL)
                .await
                .unwrap();
            if matches!(outcome, InboxOutcome::Control) {
                self.inbox.confirm_delivered().await.unwrap();
                return;
            }
        }
    }

    /// One poll, which must return an outcome that is a message.
    pub async fn polled_message(&mut self) -> Vec<u8> {
        let outcome = self.inbox.poll().await.unwrap().expect("a message");
        message(&self.contact.profile, outcome).to_vec()
    }
}

/// Alice sent a first message to Bob (through his intro queue, no grant exists
/// yet) and Bob, who read it, accepted her: each holds the grant of the other,
/// and nothing is left in the queues of either, the answers included.
///
/// Bob's accept reached Alice through her intro queue (the grant of her first
/// message, a stranger's on a `0x01` record, was stripped, spec section 4.5.8),
/// so Alice answered it with one grant-only message into Bob's intro queue
/// (section 4.5.5, way 2, third bullet), never by `Put`, though she holds his
/// grant (ADR 0021 section 2.16). Bob reads it in one poll: an intro-source
/// control message that gives him Alice's grant and that he answers once, into
/// Alice's intro queue and never into her mailbox. Alice reads that answer and
/// answers nothing (bound B1): the exchange stops. Both reads are confirmed, so
/// neither is a replay after a restart.
pub async fn bob_has_granted_alice<'a, 'b, A, B>(alice: &mut Device<'a, A>, bob: &mut Device<'b, B>)
where
    A: NodeConnector + DirectoryConnector,
    B: NodeConnector + DirectoryConnector,
    <A as DirectoryConnector>::Node: 'a,
    <B as DirectoryConnector>::Node: 'b,
{
    let first = alice.send(&bob.card, b"first").await;
    assert_eq!(first.devices(), &[(bob.contact.device, Delivery::Intro)]);
    assert_eq!(bob.next_message().await, b"first");
    let accepted = bob.accept(&alice.card).await;
    assert!(accepted.taken_for_every_device());
    alice.next_control().await;
    assert_eq!(
        alice
            .contact
            .profile
            .received_grants_for_test()
            .unwrap()
            .len(),
        1
    );
    let bob_grants = || {
        bob.contact
            .profile
            .received_grants_for_test()
            .unwrap()
            .len()
    };
    assert_eq!(
        bob_grants(),
        0,
        "the grant of Alice's first message was stripped"
    );
    let address = alice.card.node_addresses().next().unwrap().to_owned();
    let alice_queues = queue_lengths(&address, alice.contact).await;
    assert_eq!(
        queue_lengths(&address, bob.contact).await.0,
        0,
        "Alice answered with no Put into Bob's mailbox"
    );
    let answer = bob.inbox.poll().await.unwrap();
    assert!(
        matches!(answer, Some(InboxOutcome::Control)),
        "Alice's answer to the accept, in one poll"
    );
    bob.inbox.confirm_delivered().await.unwrap();
    assert_eq!(bob_grants(), 1, "the answer carried Alice's grant");
    assert_eq!(
        queue_lengths(&address, alice.contact).await,
        (alice_queues.0, alice_queues.1 + 1),
        "the intro-source control message gets one answer, into Alice's intro queue: no Put"
    );
    alice.next_control().await;
    assert_eq!(
        queue_lengths(&address, alice.contact).await,
        alice_queues,
        "Alice read and confirmed Bob's answer"
    );
    assert_eq!(
        queue_lengths(&address, bob.contact).await,
        (0, 0),
        "Alice answered Bob's answer with nothing (B1): no Put, no intro"
    );
}

/// How many blobs the mailbox and the intro queue of `contact` at `address`
/// hold, in that order.
async fn queue_lengths(address: &str, contact: &Contact) -> (usize, usize) {
    (
        mailbox_blobs(address, contact).await.len(),
        intro_blobs(address, contact).await.len(),
    )
}

/// The blobs of the mailbox of `contact` at `address`, read with its mailbox key
/// on a connection of its own.
pub async fn mailbox_blobs(address: &str, contact: &Contact) -> Vec<Vec<u8>> {
    let mailbox = contact
        .profile
        .mailbox_for_test(&network())
        .unwrap()
        .unwrap();
    let mut node = crate::support::connect_own(address).await.unwrap();
    pigeon_sdk::port::OwnMailboxNode::fetch(&mut node, mailbox.mailbox_key())
        .await
        .unwrap()
}

/// The blobs of the intro queue of `contact` at `address`, on a connection of
/// its own.
pub async fn intro_blobs(address: &str, contact: &Contact) -> Vec<Vec<u8>> {
    let mut node = crate::support::connect_outbound(address).await.unwrap();
    pigeon_sdk::port::IntroNode::read_own_intro(
        &mut node,
        &OwnIntroQueue::of(&contact.profile),
        contact.profile.intro_signer_for_test().unwrap(),
    )
    .await
    .unwrap()
}

/// What a grantee of `owner`'s mailbox does: writes `blob` into it with the
/// write key every grantee shares, on a connection of its own.
pub async fn write_as_grantee(
    address: &str,
    owner: &Contact,
    blob: Vec<u8>,
) -> Result<(), TransportError> {
    let mailbox = owner.profile.mailbox_for_test(&network()).unwrap().unwrap();
    let mut node = crate::support::connect_outbound(address).await.unwrap();
    write_on(&mut node, mailbox.mailbox_id(), &blob, owner).await
}

/// One write on an open connection, so a test can send many on one.
pub async fn write_on(
    node: &mut Libp2pNode<ClassN>,
    mailbox_id: MailboxId,
    blob: &[u8],
    owner: &Contact,
) -> Result<(), TransportError> {
    let mailbox = owner.profile.mailbox_for_test(&network()).unwrap().unwrap();
    let sender = TestSender::new();
    pigeon_sdk::port::OutboundNode::put(
        node,
        &mailbox_id,
        blob.to_vec(),
        mailbox.write_key(),
        crate::support::now_ms(),
        sender.permit().into(),
    )
    .await
}
