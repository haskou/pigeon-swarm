// SPDX-License-Identifier: AGPL-3.0-only
//! The new seal of a copy a node took and no acknowledgement answered (ADR 0021 section 2.6.2,
//! "Re-seal"), on a messenger over real profiles: it happens once, after the wait, from the text
//! of its history row; the drop rules of a queued copy hold for it; the checks run in their order
//! with no node asked before the local ones; the reason of a copy that nothing answered is read
//! from the grants the sender holds; and the copy of the next route takes the place of the one
//! before it. The profile of Alice runs on a clock the test moves; the node is the mesh double.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, UNIX_EPOCH},
};

use pigeon_core::outbox::{
    MessageId as CoreMessageId,
    attempt::Attempt,
    settings::{OutboxSettings, OutboxValues},
    state::{
        Admission, CopyKind, DeliveryState as CoreState, DropReason, FailureReason, Round, Trigger,
    },
};
use pigeon_crypto::identity_records::device_list::RemoteDevice;
use pigeon_platform::clock::ManualClock;
use pigeon_proto::directory::DirectoryRequest;
use pigeon_store::{
    error::StoreError,
    history::Direction,
    outbox::{QueuedCopy, Route, SealedBlob, enqueue_in, finish_in},
    received_grants::{plant_row_for_a_test, remove_row_for_a_test},
};

use super::{
    history::{OneNode, SharedDirectory, node_of},
    outbox::smallest_device_cap,
    outbox_paths::{OwnPost, Watched, keep_grant_of, roles},
    outbox_resend::{card_at, node_address, refusal},
    revoked_support::{learn, revoking_list, standby_list},
    *,
};
use crate::{
    ContactCard, DeliveryState, DroppedReason, FailedReason, Messenger, ResendReport,
    directory::DirectoryClient,
    error::{IntroSendError, TransportError},
    identifiers::AccountId as SdkAccountId,
    messenger::{Delivery, MessageId},
    port::NodeConnector,
    profile::{
        CopyRoute, HistoryWriteError, QueueCopy, SentRow,
        devices::grants::gate::GrantSource,
        history::fault_hook,
        sessions::device_send::{EnqueueError, Entry, test_hook},
    },
    test_support::mesh::Mesh,
};

/// The wait before a copy nothing acknowledged is sealed again.
const WAIT: Duration = Duration::from_hours(72);

type Inbox<'a> =
    crate::Receiver<'a, <Watched as NodeConnector>::Own, <Watched as NodeConnector>::Outbound>;

/// Alice, who sent Bob a text that a node took, on a clock the test moves.
struct Scene<'a> {
    alice: &'a Party,
    messenger: Messenger<'a, Watched>,
    inbox: Inbox<'a>,
    card: ContactCard,
    network: SdkNetworkId,
    account: SdkAccountId,
    mesh: Mesh,
    directory: Arc<std::sync::Mutex<MemoryDirectory>>,
    directory_up: Arc<AtomicBool>,
    directory_budget: Arc<AtomicUsize>,
    /// The reads of the own mailbox so far.
    reads: Arc<AtomicUsize>,
    /// What the own mailbox serves.
    post: OwnPost,
    clock: ManualClock,
    id: MessageId,
}

/// Takes the directory that serves the records of `alice`: what Bob's device seals for her with.
pub(super) fn records_of(alice: &mut Party) -> DirectoryClient<MemoryDirectory> {
    std::mem::replace(
        &mut alice.served,
        DirectoryClient::new(MemoryDirectory::default()),
    )
}

pub(super) fn start() -> ManualClock {
    ManualClock::at(UNIX_EPOCH + Duration::from_hours(500_000))
}

/// Alice and Bob on profiles whose wall clock is `clock` (a copy sealed at the scene's time is
/// not ahead of Bob's clock), and the node that serves Bob's records.
pub(super) async fn parties(clock: &ManualClock) -> (Party, Party, OneNode) {
    let environment = ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock());
    let alice = party_in("alice", 3, 1, &environment).await;
    let mut bob = party_in("bob", 3, 1, &environment).await;
    let node = node_of(&mut bob);
    (alice, bob, node)
}

impl<'a> Scene<'a> {
    /// Alice sends "to bob" to the one node of the card, which takes it.
    async fn taken(alice: &'a Party, bob: &Party, node: OneNode, clock: ManualClock) -> Self {
        let (mesh, directory) = (node.mesh.clone(), Arc::clone(&node.directory));
        let directory_up = Arc::new(AtomicBool::new(true));
        let directory_budget = Arc::new(AtomicUsize::new(usize::MAX));
        let (reads, post) = (Arc::new(AtomicUsize::new(0)), OwnPost::default());
        let watched = Watched {
            node,
            reads: Arc::clone(&reads),
            directory_up: Arc::clone(&directory_up),
            directory_budget: Arc::clone(&directory_budget),
            post: post.clone(),
        };
        let messenger =
            Messenger::new(watched, &alice.profile, Arc::new(clock.wall_clock())).unwrap();
        let network = SdkNetworkId::from_proto(public());
        let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
        let card = card_at(bob, 1);
        let sent = messenger
            .send(&mut inbox, &card, &network, b"to bob")
            .await
            .unwrap();
        assert!(matches!(sent.devices(), [(_, Delivery::Intro)]), "{sent:?}");
        let id = sent.copies()[0].id;
        Self {
            alice,
            messenger,
            inbox,
            card,
            network,
            account: SdkAccountId::from_crypto(bob.account_id()),
            mesh,
            directory,
            directory_up,
            directory_budget,
            reads,
            post,
            clock,
            id,
        }
    }

    async fn resend(&mut self) -> ResendReport {
        let card = self.card.clone();
        self.resend_for(&card).await
    }

    /// A resend with the card that reaches the contact now.
    async fn resend_for(&mut self, card: &ContactCard) -> ResendReport {
        self.messenger
            .resend_queued(&mut self.inbox, &self.account, card, &self.network)
            .await
            .unwrap()
    }

    /// The state of the copy as the core names it.
    fn core(&self) -> Option<CoreState> {
        self.alice.profile.copy_state(&self.id.to_core()).unwrap()
    }

    fn state(&self) -> Option<DeliveryState> {
        self.messenger.outbox_state(&self.id).unwrap()
    }

    fn pass(&self, time: Duration) {
        self.clock.advance(time);
    }

    /// The intro blobs the node took so far.
    fn intros(&self) -> usize {
        self.mesh.stored_intros().len()
    }

    /// The bundle fetches the directory served so far.
    fn bundle_fetches(&self) -> usize {
        self.directory
            .lock()
            .unwrap()
            .requests
            .iter()
            .filter(|request| matches!(request, DirectoryRequest::FetchBundle { .. }))
            .count()
    }

    /// Every request any node was sent so far: intros, puts and directory requests.
    fn requests(&self) -> usize {
        self.mesh.intro_attempts()
            + self.mesh.all_put_attempts()
            + self.directory.lock().unwrap().requests.len()
    }
}

const AWAITING_FIRST: Option<CoreState> = Some(CoreState::AwaitingAck(Round::First));
const AWAITING_RESEALED: Option<CoreState> = Some(CoreState::AwaitingAck(Round::Reseal));

fn failed(reason: FailureReason) -> CoreState {
    CoreState::Failed(reason)
}

fn dropped(reason: DropReason) -> CoreState {
    CoreState::Dropped(reason)
}

/// The counts of a report: sent, still queued, failed, dropped.
fn counts(report: &ResendReport) -> (usize, usize, usize, usize) {
    (
        report.sent(),
        report.still_queued(),
        report.failed(),
        report.dropped(),
    )
}

#[tokio::test]
async fn a_copy_no_acknowledgement_answered_is_sealed_again_once_the_wait_has_passed() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    assert_eq!(run.core(), AWAITING_FIRST);
    assert_eq!(alice.profile.outbox_settings().reseal_wait(), WAIT);
    run.pass(WAIT.checked_sub(Duration::from_secs(1)).unwrap());

    let early = run.resend().await;

    assert_eq!(counts(&early), (0, 0, 0, 0), "nothing is due yet");
    assert_eq!(
        (early.to_send(), early.awaiting_ack()),
        (0, 1),
        "the copy waits for its acknowledgement"
    );
    assert_eq!(run.intros(), 1, "nothing was sent before the wait passed");
    assert_eq!(run.core(), AWAITING_FIRST);
    run.pass(Duration::from_secs(1));

    let report = run.resend().await;

    assert_eq!(counts(&report), (1, 0, 0, 0));
    assert_eq!(run.intros(), 2, "the node took the second seal");
    assert_eq!(
        run.core(),
        AWAITING_RESEALED,
        "the same copy, in its second round"
    );
    assert_eq!(run.state(), Some(DeliveryState::Sent));
    assert_eq!(
        alice
            .profile
            .history_page(&bob.account_id(), None, 10)
            .unwrap()
            .messages()
            .len(),
        1,
        "the text of the message is still one row, read for the seal and not written again"
    );
}

#[tokio::test]
async fn an_intro_copy_is_sealed_again_for_the_custodian_the_card_names_now() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    assert_eq!(run.mesh.intro_addresses(), [node_address(1)]);
    run.pass(WAIT);

    let report = run.resend_for(&card_at(&bob, 2)).await;

    assert_eq!(counts(&report), (1, 0, 0, 0));
    assert_eq!(
        run.mesh.intro_addresses(),
        [node_address(1), node_address(2)],
        "the new seal went to the custodian of the card, not to the one that took the first"
    );
    assert_eq!(run.core(), Some(CoreState::AwaitingAck(Round::Reseal)));
}

/// A grant of Bob's mailbox `[7; 32]` in the network named `name`, at registration version 1.
fn grant_in(name: &[u8]) -> pigeon_crypto::write_grant::ReceivedWriteGrant {
    let mut record = vec![1, u8::try_from(name.len()).unwrap()];
    record.extend_from_slice(name);
    record.extend_from_slice(&[7_u8; 32]);
    record.extend_from_slice(&[9_u8; 32]);
    record.extend_from_slice(&1_u64.to_be_bytes());
    crate::grant_node::append_node_for_tests(&mut record, 1);
    pigeon_crypto::write_grant::WriteGrant::parse(&record).unwrap()
}

#[tokio::test]
async fn a_new_seal_goes_out_in_the_network_of_the_drain_by_the_grant_held_there() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    let second = network(b"second");
    let second_network = SdkNetworkId::from_proto(second.clone());
    let mut second_inbox = run
        .messenger
        .publish_inbox(&second_network, &roles())
        .await
        .unwrap();
    let sender = bob.remote();
    alice.profile.keep_received_grant(
        &GrantSource {
            held_holder: Some(&sender),
            sender: &sender,
            sender_networks: std::slice::from_ref(&second),
        },
        &grant_in(b"second"),
    );
    run.pass(WAIT);
    // The acknowledgement could wait in the mailbox of either network.
    assert!(run.inbox.poll().await.unwrap().is_none());
    let (intros, puts) = (run.intros(), run.mesh.all_put_attempts());

    let report = run
        .messenger
        .resend_queued(&mut second_inbox, &run.account, &run.card, &second_network)
        .await
        .unwrap();

    assert_eq!(counts(&report), (1, 0, 0, 0));
    assert_eq!(
        run.mesh.all_put_attempts(),
        puts + 1,
        "a Put by the grant of the second network"
    );
    assert_eq!(run.intros(), intros, "no intro blob: a grant is held there");
}

#[tokio::test]
async fn a_new_seal_that_no_node_took_stays_queued_and_the_address_waits() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    run.pass(WAIT);
    run.mesh.answer_intros(
        std::iter::repeat_with(|| Err(IntroSendError::Transport(TransportError::TimedOut))).take(8),
    );

    let failed_try = run.resend().await;

    assert_eq!(counts(&failed_try), (0, 1, 0, 0));
    assert_eq!(
        run.core(),
        Some(CoreState::Queued(CopyKind::Message(Round::Reseal)))
    );
    let intros = run.intros();
    let requests = run.requests();

    let at_once = run.resend().await;

    assert_eq!(counts(&at_once), (0, 0, 0, 0));
    assert_eq!(
        run.core(),
        Some(CoreState::Queued(CopyKind::Message(Round::Reseal)))
    );
    assert_eq!(run.intros(), intros);
    assert_eq!(
        run.requests(),
        requests,
        "the address waits before it is asked again"
    );
}

#[tokio::test]
async fn a_new_seal_no_node_was_reached_for_leaves_the_copy_awaiting_and_the_address_waits() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    run.pass(WAIT);
    // The list fetch gets its connection; the connection of the intro seal does not.
    run.directory_budget.store(1, Ordering::SeqCst);

    let failed_try = run.resend().await;

    assert_eq!(counts(&failed_try), (0, 0, 0, 0));
    assert_eq!(run.core(), AWAITING_FIRST, "nothing was committed");
    run.directory_budget.store(usize::MAX, Ordering::SeqCst);
    let intros = run.intros();

    let at_once = run.resend().await;

    assert_eq!(counts(&at_once), (0, 0, 0, 0));
    assert_eq!(run.core(), AWAITING_FIRST);
    assert_eq!(
        run.intros(),
        intros,
        "the address waits before it is asked again"
    );
}

#[tokio::test]
async fn a_new_seal_the_custodian_refuses_for_good_ends_the_copy_as_unreachable() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    run.pass(WAIT);
    run.mesh
        .answer_intros(std::iter::repeat_with(|| Err(IntroSendError::PutRefused)).take(8));

    let report = run.resend().await;

    assert_eq!(counts(&report), (0, 0, 1, 0));
    assert_eq!(run.core(), Some(failed(FailureReason::Unreachable)));
}

#[tokio::test]
async fn a_new_seal_the_first_node_did_not_take_goes_to_the_next_node_of_the_card() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    run.pass(WAIT);
    run.mesh
        .answer_intros([Err(IntroSendError::Transport(TransportError::TimedOut))]);
    let card = ContactCard::new_crypto(
        &bob.account_id(),
        &[node_address(2), node_address(3), node_address(4)],
    )
    .unwrap();

    let report = run.resend_for(&card).await;

    assert_eq!(counts(&report), (1, 0, 0, 0));
    assert_eq!(
        run.mesh.intro_addresses().split_off(1),
        [node_address(3), node_address(4)],
        "the second intro node of the card took the seal the first one did not"
    );
    assert_eq!(run.core(), Some(CoreState::AwaitingAck(Round::Reseal)));
}

#[tokio::test]
async fn a_new_seal_that_gets_no_ticket_waits_in_its_second_round() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    run.pass(WAIT);
    run.mesh.answer_intros([
        Err(IntroSendError::TicketRefused),
        Err(IntroSendError::QueueFull),
        Err(IntroSendError::TicketRefused),
        Err(IntroSendError::QueueFull),
    ]);
    let card = ContactCard::new_crypto(
        &bob.account_id(),
        &[node_address(2), node_address(3), node_address(4)],
    )
    .unwrap();

    let report = run.resend_for(&card).await;

    assert_eq!(counts(&report), (0, 1, 0, 0));
    assert_eq!(
        run.mesh.intro_addresses().split_off(1),
        [3, 4, 4, 3].map(node_address),
        "each intro node was asked, then the flush of the address offered the queued copy to each"
    );
    assert_eq!(
        run.core(),
        Some(CoreState::Queued(CopyKind::Message(Round::Reseal)))
    );
    run.pass(Duration::from_hours(1));
    assert_eq!(counts(&run.resend_for(&card).await), (1, 0, 0, 0));
    assert_eq!(
        run.mesh.intro_addresses().split_off(5),
        [node_address(4)],
        "the last node it was sealed for is asked first"
    );
    assert_eq!(run.core(), AWAITING_RESEALED);
}

#[tokio::test]
async fn a_new_seal_the_first_node_refuses_for_good_is_offered_to_the_next_node() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    run.pass(WAIT);
    run.mesh.answer_intros([Err(IntroSendError::PutRefused)]);
    let card = ContactCard::new_crypto(
        &bob.account_id(),
        &[node_address(2), node_address(3), node_address(4)],
    )
    .unwrap();

    let report = run.resend_for(&card).await;

    assert_eq!(counts(&report), (1, 0, 0, 0));
    assert_eq!(run.core(), AWAITING_RESEALED);
    assert_eq!(
        run.mesh.intro_addresses().split_off(1),
        [node_address(3), node_address(4)],
        "each intro node was asked once"
    );
}

#[tokio::test]
async fn a_store_fault_of_the_gate_read_is_the_error_of_the_resend_and_not_a_closed_gate() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    run.pass(WAIT);
    alice
        .profile
        .damage_trust_record_for_tests(&bob.account_id());

    let refused = run
        .messenger
        .resend_queued(&mut run.inbox, &run.account, &run.card, &run.network)
        .await;

    assert!(
        matches!(refused, Err(SdkError::Store(_))),
        "a fault is surfaced, never read as a closed gate: {refused:?}"
    );
    assert_eq!(run.core(), AWAITING_FIRST);
}

/// Queues, in one transaction, a copy of the text of `row` for `device`, as a commit does and
/// tells the row the index it was written at: whether the copy was queued.
fn queue_text_copy(
    alice: &Party,
    device: &RemoteDevice,
    row: &Arc<SentRow>,
    custodian: u8,
) -> bool {
    let queue = QueueCopy::of_text(
        CopyRoute::Intro {
            custodian: vec![custodian],
        },
        Arc::clone(row),
    );
    let entry = Entry {
        admission: Admission::Message,
        text: Some(b"to bob"),
    };
    let mut queued = false;
    alice
        .profile
        .database
        .transaction(|transaction| {
            match alice.profile.enqueue_in(
                transaction,
                device,
                &queue,
                entry,
                SealedBlob::for_tests(&[1; 8]),
                1_800_000_000,
            ) {
                Ok(index) => {
                    queued = true;
                    if let Some(index) = index {
                        queue.row_written(index);
                    }
                    Ok(())
                }
                Err(EnqueueError::HistoryRow(_)) => Ok(()),
                Err(other) => Err(other.into_store()),
            }
        })
        .unwrap();
    queued
}

#[tokio::test]
async fn a_later_copy_of_a_send_whose_row_was_replaced_meanwhile_is_refused() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    let device = bob.remote();
    let (second, third) = (device_of(&bob, 2), device_of(&bob, 3));
    let row = SentRow::at(1_800_000_000_000);
    row.reaches(3);
    assert!(
        queue_text_copy(&alice, &device, &row, 1),
        "the first copy writes the row"
    );
    assert!(
        queue_text_copy(&alice, &second, &row, 2),
        "the row is still the text"
    );

    // Another handle deletes the conversation and writes new rows, one at the index the send holds.
    alice
        .profile
        .delete_history_crypto(&bob.account_id())
        .unwrap();
    assert_eq!(
        alice.profile.record_sent_text(&bob.account_id(), b"other"),
        None
    );
    assert_eq!(
        alice.profile.record_sent_text(&bob.account_id(), b"other"),
        None
    );
    let before = outbox_rows(&alice);

    assert!(
        !queue_text_copy(&alice, &third, &row, 3),
        "the cached index names another text"
    );

    assert_eq!(outbox_rows(&alice), before, "nothing was queued");
    assert_eq!(run.core(), Some(dropped(DropReason::HistoryGone)));
}

/// Device `number` of Bob's account, as a list that names it and device 1 gives it.
fn device_of(bob: &Party, number: u8) -> RemoteDevice {
    let id = pigeon_crypto::device::DeviceId::new(number).unwrap();
    let mut devices = super::confirmation::alices_devices(bob);
    devices
        .add(id, pigeon_crypto::mothers::device_auth_public_key())
        .unwrap();
    let list = super::confirmation::alices_list(bob, FIRST_VERSION + 1, &devices);
    pigeon_crypto::identity_records::device_list::VerifiedDeviceList::verify(
        &list,
        bob.account.keys().unwrap(),
        None,
    )
    .unwrap()
    .active_device(id)
    .unwrap()
}

/// The queued rows of the profile.
fn outbox_rows(alice: &Party) -> usize {
    alice
        .profile
        .database
        .names_with_prefix("outbox.q.v1.")
        .unwrap()
        .len()
}

#[tokio::test]
async fn a_copy_is_sealed_again_at_most_once_and_then_fails_as_unanswered() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    run.pass(WAIT);
    run.resend().await;
    assert_eq!(run.intros(), 2);
    run.pass(WAIT);

    let last = run.resend().await;

    assert_eq!(counts(&last), (0, 0, 1, 0));
    assert_eq!(
        run.core(),
        Some(failed(FailureReason::Unanswered)),
        "Bob never granted Alice a mailbox: the request was not answered"
    );
    assert_eq!(
        run.state(),
        Some(DeliveryState::Failed(FailedReason::Unanswered))
    );
    assert_eq!(run.intros(), 2, "no third seal");
    run.pass(WAIT);
    assert_eq!(run.resend().await, ResendReport::default());
    assert_eq!(run.intros(), 2);
}

/// Alice holds a grant of a device of Bob's account, and the copy runs through both rounds.
async fn failed_with(grant_of: impl FnOnce(&Party, &Party)) -> Option<CoreState> {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    run.pass(WAIT);
    run.resend().await;
    // The grant arrives while the new seal awaits: the reason is read when it gives up.
    grant_of(&alice, &bob);
    run.pass(WAIT);
    run.resend().await;
    run.core()
}

#[tokio::test]
async fn a_grant_of_the_device_itself_makes_the_failure_unacknowledged() {
    assert_eq!(
        failed_with(keep_grant_of).await,
        Some(failed(FailureReason::Unacknowledged))
    );
}

#[tokio::test]
async fn a_grant_of_a_sibling_device_only_makes_the_failure_unacknowledged() {
    let sibling = party_as_device("bob", 3, 2).await;
    assert_eq!(
        failed_with(|alice, _bob| keep_grant_of(alice, &sibling)).await,
        Some(failed(FailureReason::Unacknowledged)),
        "a device grants only an accepted correspondent: the account accepted"
    );
}

#[tokio::test]
async fn a_grant_in_another_network_only_makes_the_failure_unacknowledged() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    run.pass(WAIT);
    run.resend().await;
    let elsewhere = network(b"elsewhere");
    let mut other_inbox = run
        .messenger
        .publish_inbox(&SdkNetworkId::from_proto(elsewhere.clone()), &roles())
        .await
        .unwrap();
    let sender = bob.remote();
    alice.profile.keep_received_grant(
        &GrantSource {
            held_holder: Some(&sender),
            sender: &sender,
            sender_networks: std::slice::from_ref(&elsewhere),
        },
        &super::grants::received_grant(b"elsewhere"),
    );
    run.pass(WAIT);
    // The acknowledgement could wait in the mailbox of either network.
    assert!(other_inbox.poll().await.unwrap().is_none());

    run.resend().await;

    assert_eq!(run.core(), Some(failed(FailureReason::Unacknowledged)));
}

#[tokio::test]
async fn a_grant_that_cannot_be_opened_still_names_the_account_as_one_that_accepted() {
    let outcome = failed_with(|alice, bob| {
        alice
            .profile
            .damage_the_grant_stored_by(|| keep_grant_of(alice, bob));
    })
    .await;
    assert_eq!(
        outcome,
        Some(failed(FailureReason::Unacknowledged)),
        "the read looks at names only: no key is opened"
    );
}

#[tokio::test]
async fn a_name_in_the_grants_of_the_account_that_is_no_grant_keeps_the_copy_awaiting() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    run.pass(WAIT);
    run.resend().await;
    run.pass(WAIT);
    let junk = format!(
        "grant.v1.{}.not-a-grant",
        hex_of(bob.account_id().as_bytes())
    );
    plant_row_for_a_test(&alice.profile.database, &junk, b"junk").unwrap();

    let undecided = run.resend().await;

    assert_eq!(undecided.undecided(), 1);
    assert_eq!(counts(&undecided), (0, 0, 0, 0));
    assert_eq!(
        run.core(),
        AWAITING_RESEALED,
        "an error is never read as no grant: the copy stays and the next run reads again"
    );
    assert!(remove_row_for_a_test(&alice.profile.database, &junk).unwrap());
    let decided = run.resend().await;
    assert_eq!((decided.undecided(), decided.failed()), (0, 1));
    assert_eq!(run.core(), Some(failed(FailureReason::Unanswered)));
}

fn hex_of(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

#[tokio::test]
async fn a_grants_read_that_keeps_failing_ends_a_copy_past_the_lifetime_of_its_text_as_unacknowledged()
 {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    run.pass(WAIT);
    run.resend().await;
    let junk = format!(
        "grant.v1.{}.not-a-grant",
        hex_of(bob.account_id().as_bytes())
    );
    plant_row_for_a_test(&alice.profile.database, &junk, b"junk").unwrap();
    // The age limit of the text plus the wait of the new seal is ten days at the defaults.
    run.pass(Duration::from_hours(24 * 8));

    let report = run.resend().await;

    assert_eq!((report.undecided(), report.failed()), (0, 1));
    assert_eq!(
        run.core(),
        Some(failed(FailureReason::Unacknowledged)),
        "the safe label: nothing is claimed about the receiver"
    );
}

#[tokio::test]
async fn a_copy_dropped_for_a_revoked_key_is_never_sealed_again() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    learn(&alice, &bob, &revoking_list(&bob, FIRST_VERSION + 1)).unwrap();
    assert_eq!(
        run.core(),
        Some(dropped(DropReason::Revoked)),
        "the list ends it"
    );
    run.pass(WAIT);
    let requests = run.requests();

    let report = run.resend().await;

    assert_eq!(counts(&report), (0, 0, 0, 0));
    assert_eq!(run.core(), Some(dropped(DropReason::Revoked)));
    assert_eq!(run.requests(), requests, "nothing was asked or sent");
}

#[tokio::test]
async fn a_copy_dropped_for_a_sealed_account_is_never_sealed_again() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    alice
        .profile
        .database
        .transaction(|transaction| {
            alice
                .profile
                .drop_queued_for_account(transaction, &bob.account_id())
        })
        .unwrap();
    assert_eq!(run.core(), Some(dropped(DropReason::AccountSealed)));
    run.pass(WAIT);
    let requests = run.requests();

    let report = run.resend().await;

    assert_eq!(counts(&report), (0, 0, 0, 0));
    assert_eq!(run.requests(), requests);
}

#[tokio::test]
async fn a_copy_is_never_sealed_again_for_a_contact_that_is_gone() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    pigeon_store::contacts::remove_row_for_a_test(
        &alice.profile.database,
        &format!("contact.v1.{}", hex_of(bob.account_id().as_bytes())),
    )
    .unwrap();
    run.pass(WAIT);
    let requests = run.requests();

    let report = run.resend().await;

    assert_eq!(counts(&report), (0, 0, 0, 1));
    assert_eq!(run.core(), Some(dropped(DropReason::ContactGone)));
    assert_eq!(run.requests(), requests, "no node was asked");
}

#[tokio::test]
async fn a_copy_is_never_sealed_again_for_a_new_holder_of_its_device_id() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    // The node now serves the list in which a newer device holds the id and the old key stands by.
    DirectoryClient::new(SharedDirectory::of(Arc::clone(&run.directory)))
        .publish_record_proto(
            RecordKind::DeviceList,
            standby_list(&bob, FIRST_VERSION + 1),
            crate::port::SendPermit::for_test(),
        )
        .await
        .unwrap();
    run.pass(WAIT);
    let intros = run.intros();

    let report = run.resend().await;

    assert_eq!(counts(&report), (0, 0, 0, 1));
    assert_eq!(run.core(), Some(dropped(DropReason::DeviceNotActive)));
    assert_eq!(run.intros(), intros, "nothing went to the new holder");
}

#[tokio::test]
async fn a_copy_under_a_key_the_stored_contact_no_longer_holds_is_dropped_before_any_node_is_asked()
{
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    learn(&alice, &bob, &standby_list(&bob, FIRST_VERSION + 1)).unwrap();
    run.pass(WAIT);
    let requests = run.requests();

    let report = run.resend().await;

    assert_eq!(counts(&report), (0, 0, 0, 1));
    assert_eq!(run.core(), Some(dropped(DropReason::DeviceNotActive)));
    assert_eq!(run.requests(), requests, "no node was asked");
}

#[tokio::test]
async fn deleting_the_conversation_drops_the_copy_and_nothing_is_sealed_again() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;

    alice
        .profile
        .delete_history_crypto(&bob.account_id())
        .unwrap();

    assert_eq!(run.core(), Some(dropped(DropReason::HistoryGone)));
    assert_eq!(
        run.state(),
        Some(DeliveryState::Dropped(DroppedReason::HistoryGone))
    );
    run.pass(WAIT);
    let requests = run.requests();
    assert_eq!(counts(&run.resend().await), (0, 0, 0, 0));
    assert_eq!(run.requests(), requests);
}

#[tokio::test]
async fn a_copy_whose_history_row_is_missing_is_dropped_and_the_next_one_is_sealed_again() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    // A copy a node took whose text row is not there: the conversation is whole otherwise.
    let lost = CoreMessageId::from_bytes([0xEE; 16]);
    let address = SessionRecordAddress::of(&bob.remote()).unwrap();
    let settings = alice.profile.outbox_settings();
    let now = alice.profile.outbox_now().unwrap();
    let queued = QueuedCopy::new(
        lost,
        now,
        Route::Mailbox { network: vec![1] },
        Attempt::First { history_index: 99 },
        SealedBlob::for_tests(&[1, 2, 3]),
    )
    .unwrap();
    alice
        .profile
        .database
        .transaction(|transaction| {
            enqueue_in(
                transaction,
                &settings,
                &address,
                &queued,
                Admission::Message,
            )?;
            finish_in(
                transaction,
                &settings,
                &address,
                &lost,
                Trigger::NodeAccepted,
                now,
            )
        })
        .unwrap();
    run.pass(WAIT);

    let report = run.resend().await;

    assert_eq!(counts(&report), (1, 0, 0, 1));
    assert_eq!(
        alice.profile.copy_state(&lost).unwrap(),
        Some(dropped(DropReason::HistoryGone))
    );
    assert_eq!(
        run.core(),
        AWAITING_RESEALED,
        "the copy with a row is sealed again"
    );
}

#[tokio::test]
async fn a_copy_past_its_age_whose_send_gate_fails_at_every_drain_ends_as_expired() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    super::identity_change::verifies(&alice, &bob);
    super::identity_change::marks_a_change_of(&alice.profile, &bob);
    run.directory_up.store(false, Ordering::SeqCst);
    run.pass(WAIT);
    let requests = run.requests();

    let waiting = run.resend().await;

    assert_eq!(counts(&waiting), (0, 0, 0, 0));
    assert_eq!(
        run.core(),
        AWAITING_FIRST,
        "the gate keeps it, nothing ends it yet"
    );
    run.pass(Duration::from_hours(24 * 5));

    let ended = run.resend().await;

    assert_eq!(counts(&ended), (0, 0, 1, 0));
    assert_eq!(run.core(), Some(failed(FailureReason::Expired)));
    assert_eq!(
        run.requests(),
        requests,
        "the gate and no node were ever asked"
    );
}

#[tokio::test]
async fn a_copy_past_its_age_with_no_node_reachable_ends_as_expired_with_no_node_request() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    run.directory_up.store(false, Ordering::SeqCst);
    run.pass(Duration::from_hours(24 * 8));
    let requests = run.requests();

    let report = run.resend().await;

    assert_eq!(counts(&report), (0, 0, 1, 0));
    assert_eq!(run.core(), Some(failed(FailureReason::Expired)));
    assert_eq!(run.requests(), requests);
}

#[tokio::test]
async fn a_copy_past_its_age_whose_contact_or_history_row_is_gone_is_dropped_and_not_failed() {
    for lose in [
        |alice: &Party, bob: &Party| {
            pigeon_store::contacts::remove_row_for_a_test(
                &alice.profile.database,
                &format!("contact.v1.{}", hex_of(bob.account_id().as_bytes())),
            )
            .unwrap();
        },
        |alice: &Party, bob: &Party| {
            alice
                .profile
                .delete_history_crypto(&bob.account_id())
                .unwrap();
        },
    ] {
        let clock = start();
        let (alice, bob, node) = parties(&clock).await;
        let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
        // The record of a copy dropped at once outlives the days that pass.
        alice.profile.set_outbox_settings(
            OutboxSettings::new(OutboxValues {
                terminal_retention: Duration::from_hours(30 * 24),
                ..OutboxValues::default()
            })
            .unwrap(),
        );
        lose(&alice, &bob);
        run.pass(Duration::from_hours(24 * 8));

        run.resend().await;

        assert!(
            matches!(run.core(), Some(CoreState::Dropped(_))),
            "Dropped beats Expired: {:?}",
            run.core()
        );
    }
}

#[tokio::test]
async fn a_full_queue_at_the_commit_rolls_the_seal_back_and_ends_the_copy_as_failed() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    alice.profile.set_outbox_settings(smallest_device_cap());
    let row_before = alice.row_for(&bob).unwrap();
    let other = super::send_conflict::OtherHandle::of(&alice, &bob);
    let device = bob.remote();
    let _hook = test_hook::set(move || {
        // Between the seal and its commit the queue of the device fills, as another process would.
        for _ in 0..16 {
            let filler = QueueCopy::fresh(CopyRoute::Intro { custodian: vec![1] });
            let _ = other
                .profile
                .queue_copy_for_tests(&device, &filler, &[1; 8], 1);
        }
    });
    run.pass(WAIT);

    let report = run.resend().await;

    assert_eq!(counts(&report), (0, 0, 1, 0));
    assert_eq!(run.core(), Some(failed(FailureReason::Unanswered)));
    assert_eq!(run.intros(), 1, "the seal was never sent");
    assert_eq!(
        alice.row_for(&bob).unwrap(),
        row_before,
        "the ratchet did not move"
    );
}

#[tokio::test]
async fn due_copies_above_the_queued_room_of_the_device_fail_at_once_and_the_others_cost_one_bundle()
 {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    // Nineteen more texts a node took: twenty copies await their acknowledgement.
    for n in 0..19 {
        run.messenger
            .send(
                &mut run.inbox,
                &run.card,
                &run.network,
                format!("text {n}").as_bytes(),
            )
            .await
            .unwrap();
    }
    alice.profile.set_outbox_settings(smallest_device_cap());
    run.mesh
        .answer_intros((0..64).map(|_| refusal()).collect::<Vec<_>>());
    let bundles = run.bundle_fetches();
    run.pass(WAIT);

    let report = run.resend().await;

    assert_eq!(
        report.failed(),
        4,
        "sixteen fit the room, four are over it: {report:?}"
    );
    assert_eq!(report.sent(), 0);
    assert_eq!(report.still_queued(), 1, "the address is stuck: one count");
    assert_eq!(
        run.bundle_fetches(),
        bundles + 1,
        "the first copy starts one state, which the fifteen after it use"
    );
}

#[tokio::test]
async fn the_copy_of_the_next_route_takes_the_place_of_the_copy_before_it_under_the_same_id() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mesh = node.mesh.clone();
    let watched = Watched {
        node,
        reads: Arc::new(AtomicUsize::new(0)),
        directory_up: Arc::new(AtomicBool::new(true)),
        directory_budget: Arc::new(AtomicUsize::new(usize::MAX)),
        post: OwnPost::default(),
    };
    let messenger = Messenger::new(watched, &alice.profile, Arc::new(clock.wall_clock())).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
    let card = ContactCard::new_crypto(
        &bob.account_id(),
        &[node_address(1), node_address(2), node_address(3)],
    )
    .unwrap();
    // Node 1 is the mailbox node of the card; the first intro node (2) does not answer and the
    // next (3) takes the message.
    mesh.answer_intros([refusal()]);

    let sent = messenger
        .send(&mut inbox, &card, &network, b"to bob")
        .await
        .unwrap();

    assert!(matches!(sent.devices(), [(_, Delivery::Intro)]), "{sent:?}");
    let id = sent.copies()[0].id.to_core();
    assert_eq!(sent.copies().len(), 1);
    assert_eq!(alice.profile.copy_state(&id).unwrap(), AWAITING_FIRST);
    let address = SessionRecordAddress::of(&bob.remote()).unwrap();
    assert_eq!(
        alice.profile.finished_states_for_test(&address).unwrap(),
        [],
        "the first route's copy ended nothing: the second took its place"
    );
    assert_eq!(
        alice
            .profile
            .history_page(&bob.account_id(), None, 10)
            .unwrap()
            .messages()
            .iter()
            .map(pigeon_store::history::StoredMessage::direction)
            .collect::<Vec<_>>(),
        [Direction::Sent],
        "one row for the send"
    );
}

#[tokio::test]
async fn the_copy_of_the_next_route_that_fails_to_commit_leaves_the_copy_before_it_live() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mesh = node.mesh.clone();
    let watched = Watched {
        node,
        reads: Arc::new(AtomicUsize::new(0)),
        directory_up: Arc::new(AtomicBool::new(true)),
        directory_budget: Arc::new(AtomicUsize::new(usize::MAX)),
        post: OwnPost::default(),
    };
    let messenger = Messenger::new(watched, &alice.profile, Arc::new(clock.wall_clock())).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
    let card = ContactCard::new_crypto(
        &bob.account_id(),
        &[node_address(1), node_address(2), node_address(3)],
    )
    .unwrap();
    mesh.answer_intros([refusal(), refusal()]);
    // The seal for the second node meets a store that refuses the commit.
    let rounds = std::rc::Rc::new(std::cell::Cell::new(0_usize));
    let _hook = test_hook::set({
        let rounds = std::rc::Rc::clone(&rounds);
        move || rounds.set(rounds.get() + 1)
    });

    let sent = messenger
        .send(&mut inbox, &card, &network, b"to bob")
        .await
        .unwrap();

    // Both nodes timed out: the one copy is queued, bound to the second node, never twice.
    assert!(
        matches!(sent.devices(), [(_, Delivery::Queued)]),
        "{sent:?}"
    );
    assert_eq!(sent.copies().len(), 1);
    let id = sent.copies()[0].id.to_core();
    assert_eq!(
        alice.profile.copy_state(&id).unwrap(),
        Some(CoreState::Queued(CopyKind::Message(Round::First)))
    );
    let queued = alice
        .profile
        .queue_head(
            &SessionRecordAddress::of(&bob.remote()).unwrap(),
            &OwnMailboxes::unread(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        queued.id(),
        &id,
        "one live copy of the message for the device"
    );
    assert!(rounds.get() >= 2, "the seal of each route ran its commit");
}

#[tokio::test]
async fn a_history_write_error_in_the_commit_of_the_first_copy_fails_the_whole_send() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    // Bob's list names a second active device: its seal must never be asked for.
    let mut devices = super::confirmation::alices_devices(&bob);
    devices
        .add(
            pigeon_crypto::device::DeviceId::new(2).unwrap(),
            pigeon_crypto::mothers::device_auth_public_key(),
        )
        .unwrap();
    let list = super::confirmation::alices_list(&bob, FIRST_VERSION + 1, &devices);
    super::confirmation::serve_list(&mut bob, list).await;
    let node = node_of(&mut bob);
    let (mesh, directory) = (node.mesh.clone(), Arc::clone(&node.directory));
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
    let row_before = alice.row_for(&bob);
    let _fault = fault_hook::set(|| Err(StoreError::StorageMissingOrPresent));

    let refused = messenger
        .send(&mut inbox, &card_at(&bob, 1), &network, b"to bob")
        .await;

    assert_eq!(
        refused.unwrap_err(),
        SdkError::HistoryWrite(HistoryWriteError::Unavailable)
    );
    let names = alice.profile.database.names_with_prefix("").unwrap();
    assert!(
        names
            .iter()
            .all(|name| !name.starts_with("outbox.") && !name.starts_with("history.")),
        "no copy and no history row: {names:?}"
    );
    assert_eq!(
        alice.row_for(&bob),
        row_before,
        "the session record is unchanged"
    );
    assert_eq!(
        alice.profile.is_correspondent_crypto(&bob.account_id()),
        Ok(true),
        "the accepted-correspondent record is written before the first seal and stays"
    );
    assert_eq!(mesh.intro_attempts() + mesh.all_put_attempts(), 0);
    let bundle_fetches = directory
        .lock()
        .unwrap()
        .requests
        .iter()
        .filter(|request| matches!(request, DirectoryRequest::FetchBundle { .. }))
        .count();
    assert_eq!(
        bundle_fetches, 1,
        "only the first device was routed: no request for the second"
    );
}

mod inbox_first;
mod new_state;
mod queued_again;
mod request_settle;
mod sealed_state;
mod sender_time;
