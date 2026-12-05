// SPDX-License-Identifier: AGPL-3.0-only
//! The resend of the durable outbox on a messenger over real profiles (ADR 0021 section
//! 2.6.2): an intro copy no node took stays queued, shows once in the history, goes only to the
//! custodian it was sealed for, waits between two failed tries, and is sent once. The node is the
//! mesh double; the keys, sessions and records are real.

use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use pigeon_crypto::clock::Clock;
use pigeon_store::history::Direction;

use super::{
    history::{OneNode, node_of},
    *,
};
use crate::{
    ContactCard, DeliveryState, Messenger, NodeRoles,
    directory::DirectoryClient,
    error::{IntroSendError, TransportError},
    identifiers::AccountId as SdkAccountId,
    messenger::Delivery,
    profile::{CopyRoute, QueueCopy},
    test_network::fixed_peer_id,
};

/// A clock a test moves forward: the wait of an address is read from it.
struct StepClock(Mutex<SystemTime>);

impl StepClock {
    fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(TestClock.now())))
    }

    fn pass(&self, time: Duration) {
        *self.0.lock().unwrap() += time;
    }
}

impl Clock for StepClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
}

/// The address of the node number `index`: its peer id is the custodian of an intro copy.
pub(super) fn node_address(index: u8) -> String {
    format!("/ip4/10.0.0.{index}/tcp/4001/p2p/{}", fixed_peer_id(index))
}

pub(super) fn card_at(bob: &Party, index: u8) -> ContactCard {
    ContactCard::new_crypto(&bob.account_id(), &[node_address(index)]).unwrap()
}

/// The conversation `owner` holds with `peer`, newest first.
fn texts_of(owner: &Party, peer: &Party) -> Vec<(String, Direction)> {
    owner
        .profile
        .history_page(&peer.account_id(), None, 100)
        .unwrap()
        .messages()
        .iter()
        .map(|message| {
            (
                String::from_utf8(message.text().to_vec()).unwrap(),
                message.direction(),
            )
        })
        .collect()
}

pub(super) fn refusal() -> Result<(), IntroSendError> {
    Err(IntroSendError::Transport(TransportError::TimedOut))
}

/// Alice and Bob, and the node that serves Bob's records: it times out the first intro it is
/// sent when `refuse_first` is set.
pub(super) async fn scene(refuse_first: bool) -> (Party, Party, OneNode) {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let node = node_of(&mut bob);
    if refuse_first {
        node.mesh.answer_intros([refusal()]);
    }
    (alice, bob, node)
}

#[tokio::test]
async fn a_message_every_device_refused_at_first_is_queued_and_shows_once_in_the_history() {
    let (alice, bob, node) = scene(true).await;
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = NodeRoles::choose(&[node_address(1)]).unwrap();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();

    let sent = messenger
        .send(&mut inbox, &card_at(&bob, 1), &network, b"to bob")
        .await
        .unwrap();

    assert!(
        matches!(sent.devices(), [(_, Delivery::Queued)]),
        "{sent:?}"
    );
    assert_eq!(sent.copies().len(), 1);
    assert!(!sent.delivered_to_all());
    assert_eq!(
        texts_of(&alice, &bob),
        [("to bob".to_owned(), Direction::Sent)],
        "one row for the send, though no node took the copy"
    );
}

#[tokio::test]
async fn a_queued_intro_copy_is_sent_by_the_resend_once_and_ends_as_sent() {
    let (alice, bob, node) = scene(true).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger
        .publish_inbox(&network, &NodeRoles::choose(&[node_address(1)]).unwrap())
        .await
        .unwrap();
    let card = card_at(&bob, 1);
    let sent = messenger
        .send(&mut inbox, &card, &network, b"to bob")
        .await
        .unwrap();
    let copy = sent.copies()[0];
    let account = SdkAccountId::from_crypto(bob.account_id());
    assert_eq!(
        messenger
            .outbox_state(&account, copy.device, &copy.id)
            .unwrap(),
        Some(DeliveryState::Queued)
    );

    let report = messenger
        .resend_queued(&mut inbox, &account, &card, &network)
        .await
        .unwrap();

    assert_eq!(
        (report.sent(), report.still_queued(), report.failed()),
        (1, 0, 0)
    );
    assert_eq!(
        messenger
            .outbox_state(&account, copy.device, &copy.id)
            .unwrap(),
        Some(DeliveryState::Sent)
    );
    assert_eq!(
        mesh.stored_intros().len(),
        1,
        "the node stored the copy once"
    );
    let again = messenger
        .resend_queued(&mut inbox, &account, &card, &network)
        .await
        .unwrap();
    assert_eq!(
        (
            again.sent(),
            again.still_queued(),
            again.failed(),
            again.dropped()
        ),
        (0, 0, 0, 0)
    );
    assert_eq!(
        mesh.stored_intros().len(),
        1,
        "a copy a node took is not sent again"
    );
    assert_eq!(
        texts_of(&alice, &bob).len(),
        1,
        "the resend writes no history row"
    );
}

#[tokio::test]
async fn an_intro_copy_goes_only_to_the_custodian_it_was_sealed_for() {
    let clock = StepClock::new();
    let (alice, bob, node) = scene(true).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock.clone()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger
        .publish_inbox(&network, &NodeRoles::choose(&[node_address(1)]).unwrap())
        .await
        .unwrap();
    let sent = messenger
        .send(&mut inbox, &card_at(&bob, 1), &network, b"to bob")
        .await
        .unwrap();
    assert!(matches!(sent.devices(), [(_, Delivery::Queued)]));
    let account = SdkAccountId::from_crypto(bob.account_id());

    // The card now names another node only: the copy was sealed with the bundle of node 1.
    let elsewhere = messenger
        .resend_queued(&mut inbox, &account, &card_at(&bob, 2), &network)
        .await
        .unwrap();

    assert_eq!((elsewhere.sent(), elsewhere.still_queued()), (0, 1));
    assert!(
        !mesh.intro_addresses().contains(&node_address(2)),
        "no intro went to a node the copy was not sealed for"
    );
    clock.pass(Duration::from_hours(1));
    let custodian = messenger
        .resend_queued(&mut inbox, &account, &card_at(&bob, 1), &network)
        .await
        .unwrap();
    assert_eq!(custodian.sent(), 1, "the custodian takes it");
}

#[tokio::test]
async fn an_address_that_failed_waits_and_is_tried_again_after_its_backoff() {
    let clock = StepClock::new();
    let (alice, bob, node) = scene(true).await;
    node.mesh.answer_intros([refusal()]);
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock.clone()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger
        .publish_inbox(&network, &NodeRoles::choose(&[node_address(1)]).unwrap())
        .await
        .unwrap();
    let card = card_at(&bob, 1);
    messenger
        .send(&mut inbox, &card, &network, b"to bob")
        .await
        .unwrap();
    let account = SdkAccountId::from_crypto(bob.account_id());

    let failed = messenger
        .resend_queued(&mut inbox, &account, &card, &network)
        .await
        .unwrap();
    let attempts = mesh.intro_attempts();
    let waiting = messenger
        .resend_queued(&mut inbox, &account, &card, &network)
        .await
        .unwrap();

    assert_eq!((failed.sent(), failed.still_queued()), (0, 1));
    assert_eq!(mesh.intro_attempts(), attempts, "the address waits: no try");
    assert_eq!((waiting.sent(), waiting.still_queued()), (0, 0));
    clock.pass(Duration::from_hours(1));
    let later = messenger
        .resend_queued(&mut inbox, &account, &card, &network)
        .await
        .unwrap();
    assert_eq!(later.sent(), 1, "after the longest wait the address is due");
}

#[tokio::test]
async fn a_copy_older_than_the_age_limit_ends_as_failed_and_is_never_sent() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger
        .publish_inbox(&network, &NodeRoles::choose(&[node_address(1)]).unwrap())
        .await
        .unwrap();
    let card = card_at(&bob, 1);
    // A first message the node takes: Alice now holds the contact of Bob.
    messenger
        .send(&mut inbox, &card, &network, b"to bob")
        .await
        .unwrap();
    let account = SdkAccountId::from_crypto(bob.account_id());
    // A copy queued eight days ago, past the age limit of seven.
    let stale = QueueCopy::fresh(CopyRoute::Intro {
        custodian: fixed_peer_id(1).to_bytes(),
    });
    let queued_at = alice.profile.outbox_now().unwrap() - 8 * 24 * 3600;
    alice
        .profile
        .database
        .transaction(|transaction| {
            alice
                .profile
                .enqueue_in(transaction, &bob.remote(), &stale, &[7; 100], queued_at)
        })
        .unwrap();
    let attempts = mesh.intro_attempts();

    let report = messenger
        .resend_queued(&mut inbox, &account, &card, &network)
        .await
        .unwrap();

    assert_eq!((report.sent(), report.failed()), (0, 1));
    let planted_state = alice
        .profile
        .queue_state(&SessionRecordAddress::of(&bob.remote()).unwrap(), &stale.id)
        .unwrap();
    assert_eq!(
        planted_state,
        Some(pigeon_core::outbox::state::DeliveryState::Failed(
            pigeon_core::outbox::state::FailureReason::Expired
        ))
    );
    assert_eq!(
        mesh.intro_attempts(),
        attempts,
        "an expired copy is not sent"
    );
}

#[tokio::test]
async fn a_copy_for_a_key_that_lost_its_id_to_a_newer_device_is_dropped_and_never_sent() {
    let (alice, bob, node) = scene(true).await;
    let (mesh, directory) = (node.mesh.clone(), Arc::clone(&node.directory));
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger
        .publish_inbox(&network, &NodeRoles::choose(&[node_address(1)]).unwrap())
        .await
        .unwrap();
    let card = card_at(&bob, 1);
    let sent = messenger
        .send(&mut inbox, &card, &network, b"for the old key")
        .await
        .unwrap();
    let copy = sent.copies()[0];
    let account = SdkAccountId::from_crypto(bob.account_id());
    // The node now serves the list in which a newer device holds the id and the old key stands by.
    DirectoryClient::new(super::history::SharedDirectory::of(directory))
        .publish_record_proto(
            RecordKind::DeviceList,
            super::revoked_support::standby_list(&bob, FIRST_VERSION + 1),
            crate::port::SendPermit::for_test(),
        )
        .await
        .unwrap();
    let attempts = mesh.intro_attempts();

    let report = messenger
        .resend_queued(&mut inbox, &account, &card, &network)
        .await
        .unwrap();

    assert_eq!(
        (report.sent(), report.still_queued(), report.dropped()),
        (0, 0, 1)
    );
    assert_eq!(
        mesh.intro_attempts(),
        attempts,
        "nothing went to the new holder"
    );
    let old = SessionRecordAddress::of(&bob.remote()).unwrap();
    assert_eq!(
        alice.profile.queue_state(&old, &copy.id.to_core()).unwrap(),
        Some(pigeon_core::outbox::state::DeliveryState::Dropped(
            pigeon_core::outbox::state::DropReason::DeviceNotActive
        ))
    );
    assert_eq!(
        messenger
            .outbox_state(&account, copy.device, &copy.id)
            .unwrap(),
        None,
        "the state is read by the active holder, and the id has another holder now"
    );
}

#[tokio::test]
async fn a_copy_queued_before_a_restart_is_sent_once_after_it() {
    let (mut alice, bob, node) = scene(true).await;
    let (mesh, directory) = (node.mesh.clone(), Arc::clone(&node.directory));
    let network = SdkNetworkId::from_proto(public());
    let roles = NodeRoles::choose(&[node_address(1)]).unwrap();
    let card = card_at(&bob, 1);
    let copy = {
        let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
        let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
        let sent = messenger
            .send(&mut inbox, &card, &network, b"kept across a restart")
            .await
            .unwrap();
        assert!(matches!(sent.devices(), [(_, Delivery::Queued)]));
        sent.copies()[0]
    };
    alice.restart();
    let node = OneNode {
        directory,
        mesh: mesh.clone(),
    };
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let account = SdkAccountId::from_crypto(bob.account_id());
    assert_eq!(
        messenger
            .outbox_state(&account, copy.device, &copy.id)
            .unwrap(),
        Some(DeliveryState::Queued),
        "the file kept the copy"
    );

    let report = messenger
        .resend_queued(&mut inbox, &account, &card, &network)
        .await
        .unwrap();
    let again = messenger
        .resend_queued(&mut inbox, &account, &card, &network)
        .await
        .unwrap();

    assert_eq!(report.sent(), 1);
    assert_eq!((again.sent(), again.still_queued()), (0, 0));
    assert_eq!(
        mesh.stored_intros().len(),
        1,
        "the node stored the copy once"
    );
}
