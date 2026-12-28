// SPDX-License-Identifier: AGPL-3.0-only
//! The new seal of a copy that a node took and no acknowledgement answered (ADR 0021 section
//! 2.6.2, "Re-seal"), against the real `pigeon-node` binary. The profile of every party reads a
//! wall clock the test moves: the wait before a re-seal is 72 hours and no test sleeps. The
//! messenger of a party keeps the system clock (or a clock a few seconds ahead of it), so the
//! proofs of its puts stay inside the window of the node.
//!
//! A text the node took and the receiver lost reaches the receiver once through the new seal and
//! its acknowledgement ends the copy under the id it had; an intro copy whose custodian ended
//! custody is sealed again for the intro queue of the contact's other node; a copy nothing
//! answers ends as failed, with the reason the grants of the sender give; and the original and
//! the new seal both reach the receiver, which shows the text once. A person who deleted the contact
//! or the message request of the sender gets a text it wrote after that in a new request, and once
//! that person adds the sender again both sides write to the mailbox of the other. When that person
//! adds the sender again and writes, the texts it lost come at the next resend, with no wait.

use std::{sync::Arc, time::Duration};

use pigeon_crypto::{clock::Clock, mailbox_write_proof::BlobDigest};
use pigeon_platform::clock::{ManualClock, SystemClock};
use pigeon_proto::mailbox_v1::{MailboxBlobDigest, MailboxBlobDigests};
use pigeon_sdk::{
    AccountId, ContactCard, DeliveryState, DeviceId, FailedReason, Handle, HandleLimits,
    InboxOutcome, MessageRequestPageSize, Messenger, NodeRoles, OutgoingText, Profile,
    PublishRequest, Receiver, ReceiverId, ResendReport,
    messenger::{Delivery, MIN_RECEIVE_POLL_INTERVAL, MessageId, SendReport},
    port::{NodeConnector, OwnMailboxNode as _},
};

use super::{
    WAIT,
    delivery_ack::{AheadClock, PAST_THE_FIRST_DELAY},
    seen_message::shown_until_quiet,
};
use crate::support::{
    self, displayed_seed::confirm_new_identity, networks::network, node_process::NodeProcess,
    recording_connector::Recording, test_cost_environment, username::roles_of,
};

const PASSWORD: &str = "re-seal test password";
/// A little past the wait before a re-seal (72 hours, the default of the outbox settings).
pub(super) const PAST_THE_WAIT: Duration = Duration::from_mins(72 * 60 + 1);

/// One account with one device, whose profile reads the manual clock.
pub(super) struct Party {
    pub(super) profile: Profile,
    pub(super) account_id: AccountId,
    pub(super) device: DeviceId,
    pub(super) clock: ManualClock,
    _directory: tempfile::TempDir,
}

impl Party {
    /// A new account published at each of `addresses`, then reopened with its password alone, with
    /// a mailbox in `public`; its wall clock starts at the real time.
    pub(super) async fn published_at(addresses: &[&str]) -> Self {
        let (confirmed, _seed) = confirm_new_identity();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let clock = ManualClock::at_unix_secs(now);
        let environment = test_cost_environment().with_wall_clock(clock.wall_clock());
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let mut identity = confirmed
            .open_profile_in(&path, PASSWORD.as_bytes(), &environment)
            .unwrap();
        for address in addresses {
            identity
                .publish(
                    &crate::support::connector(),
                    &PublishRequest {
                        node_address: (*address).to_owned(),
                        networks: vec![b"public".to_vec()],
                        one_time_prekeys: 3,
                    },
                    &SystemClock,
                )
                .await
                .unwrap();
        }
        drop(identity);
        let profile = Profile::open_existing_in(&path, PASSWORD.as_bytes(), &environment).unwrap();
        profile
            .create_mailbox_for_test(&network(), &SystemClock)
            .unwrap();
        Self {
            account_id: profile.device_account().unwrap().account_id().unwrap(),
            device: profile.device_id(),
            profile,
            clock,
            _directory: directory,
        }
    }

    /// The party after its application was closed and opened again: only the database is kept, and
    /// the clock goes on.
    pub(super) fn reopened(self) -> Self {
        let Self {
            profile,
            account_id,
            device,
            clock,
            _directory: directory,
        } = self;
        drop(profile);
        let environment = test_cost_environment().with_wall_clock(clock.wall_clock());
        let path = directory.path().join("profile.db");
        Self {
            profile: Profile::open_existing_in(&path, PASSWORD.as_bytes(), &environment).unwrap(),
            account_id,
            device,
            clock,
            _directory: directory,
        }
    }
}

pub(super) type PartyInbox<'a> =
    Receiver<'a, <Recording as NodeConnector>::Own, <Recording as NodeConnector>::Outbound>;

/// The device of a party: its messenger over the recording connector, its receiver and its card.
pub(super) struct Device<'a> {
    pub(super) profile: &'a Profile,
    pub(super) messenger: Messenger<'a, Recording>,
    pub(super) inbox: PartyInbox<'a>,
    pub(super) card: ContactCard,
}

impl<'a> Device<'a> {
    pub(super) async fn start(
        party: &'a Party,
        connector: Recording,
        roles: &NodeRoles,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let messenger = Messenger::new(connector, &party.profile, clock).unwrap();
        let inbox = messenger.publish_inbox(&network(), roles).await.unwrap();
        let card = messenger
            .contact_card(&pigeon_sdk::NetworkId::public(), roles)
            .await
            .unwrap();
        Self {
            profile: &party.profile,
            messenger,
            inbox,
            card,
        }
    }

    pub(super) async fn on_the_system_clock(
        party: &'a Party,
        connector: Recording,
        roles: &NodeRoles,
    ) -> Self {
        Self::start(party, connector, roles, Arc::new(SystemClock)).await
    }

    pub(super) async fn send(&mut self, to: &ContactCard, text: &[u8]) -> SendReport {
        self.messenger
            .send(&mut self.inbox, to, &network(), text)
            .await
            .unwrap()
    }

    pub(super) async fn accept(&mut self, to: &ContactCard) -> SendReport {
        self.messenger
            .accept(&mut self.inbox, to, &network())
            .await
            .unwrap()
            .into_reply()
            .unwrap()
    }

    /// The drain of the copies queued or awaiting for `to`, with the card that reaches it now.
    pub(super) async fn resend(&mut self, to: &Party, card: &ContactCard) -> ResendReport {
        self.messenger
            .resend_queued(&mut self.inbox, &to.account_id, card, &network())
            .await
            .unwrap()
    }

    pub(super) fn state(&self, id: &MessageId) -> DeliveryState {
        self.messenger.outbox_state(id).unwrap().unwrap()
    }

    pub(super) async fn next_message(&mut self) -> Vec<u8> {
        support::text_of(self.profile, &mut self.inbox).await
    }

    /// Waits until a control message was read.
    pub(super) async fn next_control(&mut self) {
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
}

/// Alice sent a first message through the intro queue and Bob, who read it, accepted her: she
/// holds the grant of his mailbox, so her next messages go by `Put`.
pub(super) async fn granted(alice: &mut Device<'_>, bob: &mut Device<'_>) {
    let first = alice.send(&bob.card, b"first").await;
    assert_eq!(first.devices().len(), 1);
    assert_eq!(bob.next_message().await, b"first");
    assert!(bob.accept(&alice.card).await.taken_for_every_device());
    alice.next_control().await;
}

/// The newest blob a node holds for the mailbox of `bob`, taken out of it unread: a copy a node
/// took and the receiver lost. Returns how many blobs the mailbox held.
pub(super) async fn lose_the_newest_blob_of(bob: &Party, address: &str) -> usize {
    let mailbox = bob.profile.mailbox_for_test(&network()).unwrap().unwrap();
    let blobs = support::blobs_of(address, &mailbox).await;
    let newest = blobs.last().expect("the node holds the copy");
    crate::support::connect_own(address)
        .await
        .unwrap()
        .confirm(
            mailbox.mailbox_key(),
            support::now_ms(),
            &MailboxBlobDigests::new(vec![MailboxBlobDigest::new(
                *BlobDigest::of(newest).as_bytes(),
            )])
            .unwrap(),
        )
        .await
        .unwrap();
    blobs.len()
}

/// How many blobs the node holds for the mailbox of `bob`.
pub(super) async fn blobs_for(bob: &Party, address: &str) -> usize {
    let mailbox = bob.profile.mailbox_for_test(&network()).unwrap().unwrap();
    support::blobs_of(address, &mailbox).await.len()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_copy_a_node_took_and_the_receiver_lost_reaches_it_once_through_a_new_seal() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let roles = roles_of(&address);
    let (alice, bob) = (
        Party::published_at(&[&address]).await,
        Party::published_at(&[&address]).await,
    );
    let bobs_clock = Arc::new(AheadClock::default());
    let mut alice_device = Device::on_the_system_clock(&alice, Recording::new(), &roles).await;
    let mut bob_device = Device::start(
        &bob,
        Recording::new(),
        &roles,
        Arc::clone(&bobs_clock) as Arc<dyn Clock>,
    )
    .await;
    granted(&mut alice_device, &mut bob_device).await;
    // Alice answered Bob's accept into his intro queue, never by `Put` (ADR 0021 section 2.16): Bob
    // reads her grant before the text and answers it once into hers, and Alice reads that answer.
    bob_device.next_control().await;
    alice_device.next_control().await;
    let second = alice_device.send(&bob_device.card, b"second").await;
    assert_eq!(second.devices(), &[(bob.device, Delivery::Put)]);
    let id = second.copies()[0].id;
    let held = lose_the_newest_blob_of(&bob, &address).await;
    assert_eq!(
        blobs_for(&bob, &address).await,
        held - 1,
        "the node took it"
    );

    // Before the wait nothing is sealed again.
    let early = alice_device.resend(&bob, &bob_device.card).await;
    assert_eq!(early.sent(), 0);

    // After it the text is sealed again from the history row; the message request "first", which
    // nothing answered either, goes with it.
    alice.clock.advance(PAST_THE_WAIT);
    let report = alice_device.resend(&bob, &bob_device.card).await;
    assert_eq!(report.sent(), 2, "{report:?}");
    assert_eq!(alice_device.state(&id), DeliveryState::Sent);
    assert_eq!(
        bob_device.next_message().await,
        b"second",
        "the text that was lost reads once"
    );
    assert!(
        shown_until_quiet(&mut bob_device).await.is_empty(),
        "the new seal of the request he read already shows nothing"
    );

    // The acknowledgement of the new seal carries the id of the first one: it ends the copy.
    bobs_clock.move_ahead(PAST_THE_FIRST_DELAY);
    // The request "first" is acknowledged too: once when Alice's grant reached Bob and settled
    // it, and its new seal is a copy of an id he shows already, one more.
    let acknowledged = bob_device.resend(&alice, &alice_device.card).await;
    assert_eq!(acknowledged.sent(), 3);
    for _ in 0..3 {
        alice_device.next_control().await;
    }
    assert_eq!(alice_device.state(&id), DeliveryState::Acknowledged);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_copy_its_custodian_took_and_lost_is_sealed_again_and_read_once() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let roles = roles_of(&address);
    let (alice, bob) = (
        Party::published_at(&[&address]).await,
        Party::published_at(&[&address]).await,
    );
    let held = Recording::new();
    let mut alice_device = Device::on_the_system_clock(&alice, held.clone(), &roles).await;
    let mut bob_device = Device::on_the_system_clock(&bob, Recording::new(), &roles).await;
    held.hold_intros();

    // The custodian answers "stored" and loses the blob with its custody.
    let first = alice_device.send(&bob_device.card, b"hello").await;
    assert_eq!(first.devices(), &[(bob.device, Delivery::Intro)]);
    let id = first.copies()[0].id;
    assert_eq!(held.take_held_intros().len(), 1);
    held.pass_intros();

    // After the wait the text is sealed again for the intro queue the card names now, with the
    // bundle and device-list checks of a first send.
    alice.clock.advance(PAST_THE_WAIT);
    let report = alice_device.resend(&bob, &bob_device.card).await;

    assert_eq!(report.sent(), 1, "{report:?}");
    assert_eq!(held.addresses_with("send_intro").len(), 2);
    assert_eq!(bob_device.next_message().await, b"hello");
    assert_eq!(
        alice_device.state(&id),
        DeliveryState::Sent,
        "a message request is not acknowledged before it is accepted"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_copy_that_nothing_acknowledges_in_two_waits_ends_as_unacknowledged_and_is_never_sent_again()
 {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let roles = roles_of(&address);
    let (alice, bob) = (
        Party::published_at(&[&address]).await,
        Party::published_at(&[&address]).await,
    );
    let mut alice_device = Device::on_the_system_clock(&alice, Recording::new(), &roles).await;
    let mut bob_device = Device::on_the_system_clock(&bob, Recording::new(), &roles).await;
    granted(&mut alice_device, &mut bob_device).await;
    let second = alice_device.send(&bob_device.card, b"second").await;
    let id = second.copies()[0].id;
    let before = blobs_for(&bob, &address).await;

    // Bob never reads it, so nothing acknowledges either seal.
    alice.clock.advance(PAST_THE_WAIT);
    let resealed = alice_device.resend(&bob, &bob_device.card).await;
    assert_eq!(resealed.sent(), 2, "{resealed:?}");
    assert_eq!(alice_device.state(&id), DeliveryState::Sent);
    let blobs = blobs_for(&bob, &address).await;
    assert_eq!(
        blobs,
        before + 2,
        "one new seal of the text and one of the request"
    );
    alice.clock.advance(PAST_THE_WAIT);
    let ended = alice_device.resend(&bob, &bob_device.card).await;

    assert_eq!(ended.failed(), 2, "{ended:?}");
    assert_eq!(
        alice_device.state(&id),
        DeliveryState::Failed(FailedReason::Unacknowledged),
        "Bob granted a mailbox: his account accepted, so the text may be lost"
    );
    alice.clock.advance(PAST_THE_WAIT);
    assert_eq!(
        alice_device.resend(&bob, &bob_device.card).await,
        ResendReport::default()
    );
    assert_eq!(blobs_for(&bob, &address).await, blobs, "no third seal");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_copy_to_an_account_that_never_answered_ends_as_unanswered() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let roles = roles_of(&address);
    let (alice, bob) = (
        Party::published_at(&[&address]).await,
        Party::published_at(&[&address]).await,
    );
    let recording = Recording::new();
    let mut alice_device = Device::on_the_system_clock(&alice, recording.clone(), &roles).await;
    let bob_device = Device::on_the_system_clock(&bob, Recording::new(), &roles).await;
    let sent = alice_device.send(&bob_device.card, b"hello").await;
    let id = sent.copies()[0].id;

    // Bob never reads the request and never grants a mailbox.
    alice.clock.advance(PAST_THE_WAIT);
    assert_eq!(alice_device.resend(&bob, &bob_device.card).await.sent(), 1);
    alice.clock.advance(PAST_THE_WAIT);
    let ended = alice_device.resend(&bob, &bob_device.card).await;

    assert_eq!(ended.failed(), 1, "{ended:?}");
    assert_eq!(
        alice_device.state(&id),
        DeliveryState::Failed(FailedReason::Unanswered)
    );
    assert_eq!(
        recording.addresses_with("send_intro").len(),
        2,
        "the request and its one new seal"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_original_and_the_new_seal_both_reach_bob_and_their_acknowledgements_end_the_one_copy()
{
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let roles = roles_of(&address);
    let (alice, bob) = (
        Party::published_at(&[&address]).await,
        Party::published_at(&[&address]).await,
    );
    let bobs_clock = Arc::new(AheadClock::default());
    let mut alice_device = Device::on_the_system_clock(&alice, Recording::new(), &roles).await;
    let mut bob_device = Device::start(
        &bob,
        Recording::new(),
        &roles,
        Arc::clone(&bobs_clock) as Arc<dyn Clock>,
    )
    .await;
    granted(&mut alice_device, &mut bob_device).await;
    let second = alice_device.send(&bob_device.card, b"second").await;
    let id = second.copies()[0].id;
    assert_eq!(
        bob_device.next_message().await,
        b"second",
        "the original arrives"
    );

    // Its acknowledgement is held back by the first delay and has not reached Alice: the new seal
    // goes out after the wait and Bob opens the text a second time, which shows nothing (the
    // text is shown once, by its id).
    alice.clock.advance(PAST_THE_WAIT);
    assert_eq!(alice_device.resend(&bob, &bob_device.card).await.sent(), 2);
    assert_eq!(
        shown_until_quiet(&mut bob_device).await,
        Vec::<Vec<u8>>::new()
    );

    // Four acknowledgements are due, each of the id its copy carried: the request that Alice's
    // grant settled, the original, its new seal and the new seal of the request; the first one
    // that reaches Alice ends the copy and the others change nothing.
    bobs_clock.move_ahead(PAST_THE_FIRST_DELAY);
    let due = bob_device.resend(&alice, &alice_device.card).await;
    assert_eq!(due.sent(), 4, "{due:?}");
    for _ in 0..4 {
        alice_device.next_control().await;
    }
    assert_eq!(alice_device.state(&id), DeliveryState::Acknowledged);
    assert_eq!(
        alice_device.resend(&bob, &bob_device.card).await,
        ResendReport::default()
    );
}

/// Bob behind the owned handle, as an application runs him: his wall clock moves with that of
/// Alice, and the clock of his messenger can go ahead.
struct Served {
    handle: Handle,
    receiver: ReceiverId,
    card: ContactCard,
    account_id: AccountId,
    device: DeviceId,
    wall: ManualClock,
    messenger_clock: Arc<AheadClock>,
    _directory: tempfile::TempDir,
}

impl Served {
    async fn start(party: Party, roles: &NodeRoles) -> Self {
        let Party {
            profile,
            account_id,
            device,
            clock: wall,
            _directory: directory,
        } = party;
        drop(profile);
        let messenger_clock = Arc::new(AheadClock::default());
        let environment = test_cost_environment().with_wall_clock(wall.wall_clock());
        let path = directory.path().join("profile.db");
        let handle = Handle::spawn(
            HandleLimits::default(),
            Arc::clone(&messenger_clock) as Arc<dyn Clock>,
            crate::support::connector(),
            move || Profile::open_existing_in(&path, PASSWORD.as_bytes(), &environment),
        )
        .await
        .unwrap();
        let receiver = handle.publish_inbox(&network(), roles).await.unwrap();
        let card = handle
            .contact_card(&pigeon_sdk::NetworkId::public(), roles)
            .await
            .unwrap();
        Self {
            handle,
            receiver,
            card,
            account_id,
            device,
            wall,
            messenger_clock,
            _directory: directory,
        }
    }

    /// The next text, of a contact or of a message request.
    async fn next_message(&self) -> Vec<u8> {
        loop {
            let outcome = self
                .handle
                .receive(self.receiver, WAIT, MIN_RECEIVE_POLL_INTERVAL)
                .await
                .unwrap();
            if !matches!(outcome, InboxOutcome::Control) {
                return support::message_through(&self.handle, outcome)
                    .await
                    .to_vec();
            }
        }
    }

    /// Reads both own queues until nothing is left, and shows no text.
    async fn reads_no_text(&self) {
        while let Some(outcome) = self.handle.poll(self.receiver).await.unwrap() {
            assert!(matches!(outcome, InboxOutcome::Control), "a text was shown");
        }
    }

    /// How many message requests the profile holds.
    async fn requests(&self) -> usize {
        let size = MessageRequestPageSize::new(10).unwrap();
        let page = self.handle.message_requests(None, size).await.unwrap();
        page.total()
    }

    async fn send(&self, to: &ContactCard, text: &[u8]) -> SendReport {
        let text = OutgoingText::new(text.to_vec()).unwrap();
        self.handle
            .send(self.receiver, to, &network(), text)
            .await
            .unwrap()
    }
}

/// Alice drains what waits for Bob.
async fn resend_to(alice: &mut Device<'_>, bob: &Served) -> ResendReport {
    alice
        .messenger
        .resend_queued(&mut alice.inbox, &bob.account_id, &bob.card, &network())
        .await
        .unwrap()
}

/// The wait goes by and one resend of Alice brings `text`, which Bob lost, into a new request.
async fn comes_in_a_new_request(
    alice: &mut Device<'_>,
    clock: &ManualClock,
    bob: &Served,
    text: &[u8],
) {
    bob.reads_no_text().await;
    assert_eq!(bob.requests().await, 0, "the text is lost so far");
    clock.advance(PAST_THE_WAIT);
    bob.wall.advance(PAST_THE_WAIT);

    let report = resend_to(alice, bob).await;

    assert_eq!(report.sent(), 2, "the first text too: {report:?}");
    assert_eq!(bob.next_message().await, text);
    bob.reads_no_text().await;
    assert_eq!(bob.requests().await, 1);
}

/// Bob adds Alice again and each writes once: then both hold the grant of the other, and a new
/// text of Alice is acknowledged.
async fn both_write_to_the_mailbox_of_the_other(alice: &mut Device<'_>, bob: &Served) {
    bob.handle
        .add_contact(&pigeon_sdk::NetworkId::public(), &alice.card)
        .await
        .unwrap();
    assert_eq!(bob.requests().await, 0, "the request became a chat");
    bob.send(&alice.card, b"from bob").await;
    assert_eq!(alice.next_message().await, b"from bob");
    alice.send(&bob.card, b"from alice").await;
    assert_eq!(bob.next_message().await, b"from alice");

    let answer = bob.send(&alice.card, b"by put").await;
    let sent = alice.send(&bob.card, b"acknowledged").await;

    assert_eq!(answer.devices()[0].1, Delivery::Put);
    assert_eq!(sent.devices(), &[(bob.device, Delivery::Put)]);
    assert_eq!(alice.next_message().await, b"by put");
    assert_eq!(bob.next_message().await, b"acknowledged");
    let id = sent.copies()[0].id;
    bob.messenger_clock.move_ahead(PAST_THE_FIRST_DELAY);
    let alices_account = alice
        .profile
        .device_account()
        .unwrap()
        .account_id()
        .unwrap();
    let due = bob
        .handle
        .resend_queued(bob.receiver, &alices_account, &alice.card, &network())
        .await
        .unwrap();
    assert!(due.sent() > 0, "{due:?}");
    for _ in 0..due.sent() {
        alice.next_control().await;
    }
    assert_eq!(alice.state(&id), DeliveryState::Acknowledged);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_text_to_a_person_who_deleted_the_contact_comes_in_a_new_request_and_both_write_again() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let roles = roles_of(&address);
    let alice = Party::published_at(&[&address]).await;
    let mut alice_device = Device::on_the_system_clock(&alice, Recording::new(), &roles).await;
    let bob = Served::start(Party::published_at(&[&address]).await, &roles).await;
    alice_device.send(&bob.card, b"first").await;
    assert_eq!(bob.next_message().await, b"first");
    let accepted = bob
        .handle
        .accept(bob.receiver, &alice_device.card, &network())
        .await
        .unwrap();
    assert!(accepted.into_reply().unwrap().taken_for_every_device());
    alice_device.next_control().await;
    bob.handle.delete_contact(&alice.account_id).await.unwrap();

    let second = alice_device.send(&bob.card, b"second").await;

    assert_eq!(second.devices(), &[(bob.device, Delivery::Put)]);
    comes_in_a_new_request(&mut alice_device, &alice.clock, &bob, b"second").await;
    both_write_to_the_mailbox_of_the_other(&mut alice_device, &bob).await;
    bob.handle.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_text_to_a_person_who_deleted_the_request_comes_in_a_new_request_and_both_write_again() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let roles = roles_of(&address);
    let alice = Party::published_at(&[&address]).await;
    let mut alice_device = Device::on_the_system_clock(&alice, Recording::new(), &roles).await;
    let bob = Served::start(Party::published_at(&[&address]).await, &roles).await;
    alice_device.send(&bob.card, b"first").await;
    assert_eq!(bob.next_message().await, b"first");
    bob.handle
        .delete_message_request(&alice.account_id)
        .await
        .unwrap();

    let second = alice_device.send(&bob.card, b"second").await;

    assert_eq!(second.devices(), &[(bob.device, Delivery::Intro)]);
    comes_in_a_new_request(&mut alice_device, &alice.clock, &bob, b"second").await;
    both_write_to_the_mailbox_of_the_other(&mut alice_device, &bob).await;
    bob.handle.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn texts_a_person_lost_come_at_once_when_that_person_adds_the_sender_again_and_writes() {
    // About a hundred requests in a second, more than a node serves by default: it would refuse an
    // acknowledgement, which then waits for its next try.
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let roles = roles_of(&address);
    let alice = Party::published_at(&[&address]).await;
    let ahead = Arc::new(AheadClock::default());
    let clock = Arc::clone(&ahead) as Arc<dyn Clock>;
    let mut alice_device = Device::start(&alice, Recording::new(), &roles, clock).await;
    let bob = Served::start(Party::published_at(&[&address]).await, &roles).await;
    alice_device.send(&bob.card, b"first").await;
    assert_eq!(bob.next_message().await, b"first");
    let accepted = bob
        .handle
        .accept(bob.receiver, &alice_device.card, &network())
        .await
        .unwrap();
    assert!(accepted.into_reply().unwrap().taken_for_every_device());
    alice_device.next_control().await;
    bob.handle.delete_contact(&alice.account_id).await.unwrap();
    let mut lost = Vec::new();
    for text in [b"second".as_slice(), b"third"] {
        let sent = alice_device.send(&bob.card, text).await;
        assert_eq!(sent.devices(), &[(bob.device, Delivery::Put)]);
        lost.push(sent.copies()[0].id);
    }
    bob.reads_no_text().await;
    bob.handle
        .add_contact(&pigeon_sdk::NetworkId::public(), &alice_device.card)
        .await
        .unwrap();
    bob.send(&alice_device.card, b"back").await;
    assert_eq!(alice_device.next_message().await, b"back");

    // Only the delay of the acknowledgement of "back" goes by, not a second of the wait.
    ahead.move_ahead(PAST_THE_FIRST_DELAY);
    let report = resend_to(&mut alice_device, &bob).await;

    assert_eq!(
        report.sent(),
        3,
        "the first text too, behind the acknowledgement of \"back\": {report:?}"
    );
    assert_eq!(bob.next_message().await, b"second");
    assert_eq!(bob.next_message().await, b"third");
    bob.reads_no_text().await;
    assert_eq!(bob.requests().await, 0, "they are in the chat");
    bob.messenger_clock.move_ahead(PAST_THE_FIRST_DELAY);
    let acknowledged = bob
        .handle
        .resend_queued(
            bob.receiver,
            &alice.account_id,
            &alice_device.card,
            &network(),
        )
        .await
        .unwrap();
    assert_eq!(
        acknowledged.sent(),
        3,
        "of the first text too: {acknowledged:?}"
    );
    for _ in 0..acknowledged.sent() {
        alice_device.next_control().await;
    }
    for id in &lost {
        assert_eq!(alice_device.state(id), DeliveryState::Acknowledged);
    }
    bob.handle.close().await.unwrap();
}
