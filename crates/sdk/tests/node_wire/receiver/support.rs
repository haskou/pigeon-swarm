// SPDX-License-Identifier: AGPL-3.0-only
//! The helpers of the receiver tests on the real node: two published accounts,
//! a device over each, and the raw access to a mailbox that a grantee has (its
//! write key) or its owner (its mailbox key).

use std::{sync::Arc, time::Duration};

use pigeon_core::account::Account;
use pigeon_crypto::clock::Clock;
use pigeon_crypto::{
    device::DeviceId, identity::IdentityPublicKey, registration_id::RegistrationId,
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::{identity_records::NetworkId, mailbox::MailboxId};
use pigeon_sdk::{
    ContactCard, InboxOutcome, Libp2pConnector, MailboxVault as _, Messenger, NodeRoles, Profile,
    PublishRequest, Receiver,
    error::TransportError,
    libp2p_node::{ClassN, ClassU, Libp2pNode},
    messenger::{Delivery, MIN_RECEIVE_POLL_INTERVAL, SendReport},
    port::{DirectoryConnector, NodeConnector, OwnIntroQueue},
};

use crate::support::{
    self, TestSender, displayed_seed::confirm_new_identity, message, node_process::NodeProcess,
};

const NETWORK: &[u8] = b"public";
/// `NETWORK` as the hexadecimal the node's `--served-network` flag takes.
const NETWORK_HEX: &str = "7075626c6963";
const PASSWORD: &str = "receiver confirm test password";
/// How long a test waits for a message that was sent.
pub const WAIT: Duration = Duration::from_secs(30);

pub fn network() -> NetworkId {
    NetworkId::new(NETWORK.to_vec()).unwrap()
}

/// A node that takes the records of new identities of the network `public`.
pub fn node() -> (NodeProcess, String) {
    node_with(&[])
}

/// [`node`] that serves `requests` requests a second to one connection, with a
/// burst of as many (`--requests-per-second`, `--request-burst`, spec section
/// 4.5). The node drops, unanswered, every request of a connection over its
/// bucket (default 10 a second, burst 20), and a connection of a source prefix
/// takes over the bucket that an earlier connection of the same prefix left
/// parked, spent as it was; every connection of a test comes from the one
/// loopback prefix. A test that writes many blobs on one connection raises the
/// limit, so the node answers every write whatever the speed of its disk.
pub fn node_serving(requests: usize) -> (NodeProcess, String) {
    let requests = requests.to_string();
    node_with(&[
        "--requests-per-second",
        &requests,
        "--request-burst",
        &requests,
    ])
}

fn node_with(extra: &[&str]) -> (NodeProcess, String) {
    let mut flags = vec![
        "--allow-new-mailboxes",
        "--max-mailboxes",
        "16",
        "--allow-new-identities",
        "--max-identities",
        "10",
        "--served-network",
        NETWORK_HEX,
    ];
    flags.extend_from_slice(extra);
    let node = NodeProcess::spawn_with(&flags);
    let address = node.address();
    (node, address)
}

pub fn roles_of(address: &str) -> NodeRoles {
    NodeRoles::choose(&[address.to_owned()]).unwrap()
}

/// One account's first device: its profile, published at the node.
pub struct Contact {
    pub profile: Profile,
    pub device: DeviceId,
    /// The identity key the account's messages name in their clear header.
    pub identity: IdentityPublicKey,
    _directory: tempfile::TempDir,
}

impl Contact {
    /// A new account created and published at `address` the way F01 does, then
    /// reopened with its password alone.
    pub async fn published_at(address: &str) -> Self {
        let (confirmed, seed) = confirm_new_identity();
        let identity_key =
            Account::from_seed_bytes(seed.canonical.as_bytes(), RegistrationId::generate())
                .unwrap()
                .identity()
                .unwrap()
                .public_key()
                .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let identity = confirmed
            .open_profile_in(&path, PASSWORD.as_bytes(), support::test_cost_environment())
            .unwrap();
        identity
            .publish(
                &Libp2pConnector,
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
        Self {
            profile,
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
                    let text = message(other).to_vec();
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
        message(outcome).to_vec()
    }
}

/// Alice sent a first message to Bob (through his intro queue, no grant exists
/// yet) and Bob, who read it, accepted her: Alice holds the grant of Bob's
/// mailbox, and nothing is left in Bob's queues, Alice's answer to his accept
/// included.
///
/// Bob's accept reached Alice through her intro queue (the grant of her first
/// message, a stranger's on a `0x01` record, was stripped, spec section 4.5.8),
/// so Alice answered it with one grant-only `Put` into Bob's mailbox (section
/// 4.5.5, way 2, third bullet). Bob reads it in one poll: a control message that
/// gives him Alice's grant and that he answers with nothing (it came from his
/// mailbox), confirmed so it is no replay after a restart.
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
    assert!(accepted.delivered_to_all());
    alice.next_control().await;
    assert_eq!(alice.contact.profile.received_grants().unwrap().len(), 1);
    let bob_grants = || bob.contact.profile.received_grants().unwrap().len();
    assert_eq!(
        bob_grants(),
        0,
        "the grant of Alice's first message was stripped"
    );
    let address = alice.card.node_addresses().next().unwrap().to_owned();
    let alice_queues = (
        mailbox_blobs(&address, alice.contact).await.len(),
        intro_blobs(&address, alice.contact).await.len(),
    );
    let answer = bob.inbox.poll().await.unwrap();
    assert!(
        matches!(answer, Some(InboxOutcome::Control)),
        "Alice's answer to the accept, in one poll"
    );
    bob.inbox.confirm_delivered().await.unwrap();
    assert_eq!(bob_grants(), 1, "the answer carried Alice's grant");
    assert_eq!(
        (
            mailbox_blobs(&address, alice.contact).await.len(),
            intro_blobs(&address, alice.contact).await.len(),
        ),
        alice_queues,
        "a control message from the own mailbox gets no answer: no Put, no intro"
    );
}

/// The blobs of the mailbox of `contact` at `address`, read with its mailbox key
/// on a connection of its own.
pub async fn mailbox_blobs(address: &str, contact: &Contact) -> Vec<Vec<u8>> {
    let mailbox = contact.profile.load(&network()).unwrap().unwrap();
    let mut node = Libp2pNode::<ClassU>::connect(address).await.unwrap();
    pigeon_sdk::port::OwnMailboxNode::fetch(&mut node, mailbox.mailbox_key())
        .await
        .unwrap()
}

/// The blobs of the intro queue of `contact` at `address`, on a connection of
/// its own.
pub async fn intro_blobs(address: &str, contact: &Contact) -> Vec<Vec<u8>> {
    let sender = TestSender::new();
    let mut node = Libp2pNode::<ClassN>::connect(address).await.unwrap();
    pigeon_sdk::port::IntroNode::read_own_intro(
        &mut node,
        &OwnIntroQueue::of(&contact.profile),
        sender.permit(),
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
    let mailbox = owner.profile.load(&network()).unwrap().unwrap();
    let mut node = Libp2pNode::<ClassN>::connect(address).await.unwrap();
    write_on(&mut node, mailbox.mailbox_id(), &blob, owner).await
}

/// One write on an open connection, so a test can send many on one.
pub async fn write_on(
    node: &mut Libp2pNode<ClassN>,
    mailbox_id: MailboxId,
    blob: &[u8],
    owner: &Contact,
) -> Result<(), TransportError> {
    let mailbox = owner.profile.load(&network()).unwrap().unwrap();
    let sender = TestSender::new();
    pigeon_sdk::port::OutboundNode::put(
        node,
        &mailbox_id,
        blob.to_vec(),
        mailbox.write_key(),
        crate::now_ms(),
        sender.permit().into(),
    )
    .await
}
