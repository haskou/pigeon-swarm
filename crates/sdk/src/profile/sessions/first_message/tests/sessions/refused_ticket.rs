// SPDX-License-Identifier: AGPL-3.0-only
//! A first message that finds no ticket or no room at the intro node (ADR 0021 section 2.6.2,
//! rules 9 and 10): it stays queued, looks to the caller as after a node that does not answer,
//! and once the contact granted a mailbox it goes there with the same bytes, in order. The node
//! is the mesh double; the keys, sessions and records are real.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use pigeon_core::{
    outbox::state::{CopyKind, DeliveryState as CoreState, FailureReason as CoreFailure, Round},
    payload::BlobSource,
};
use pigeon_platform::clock::ManualClock;
use pigeon_store::outbox::Route;

use super::{
    confirmation::send_through,
    history::OneNode,
    outbox::address_of,
    outbox_paths::{DENIED, OwnPost, Watched, keep_grant_at, keep_grant_of},
    outbox_resend::{card_at, node_address, refusal},
    reseal::{parties, records_of, start},
    *,
};
use crate::{
    ContactCard, DeliveryState, FailedReason, Messenger, NodeRoles, ResendReport,
    error::{IntroSendError, TransportError},
    identifiers::AccountId as SdkAccountId,
    messenger::{Delivery, MessageId},
    port::NodeConnector,
    test_network::fixed_peer_id,
    test_support::mesh::Mesh,
};

/// The longest wait of an address between two tries.
const LONGEST_WAIT: Duration = Duration::from_mins(16);

/// The mailbox of the grant `keep_grant_of` keeps.
const BOB_MAILBOX: [u8; 32] = [7; 32];

fn no_ticket() -> Result<(), IntroSendError> {
    Err(IntroSendError::TicketRefused)
}

fn no_room() -> Result<(), IntroSendError> {
    Err(IntroSendError::QueueFull)
}

/// Alice, who writes to Bob by one card, on a clock the test moves.
struct Chat<'a> {
    alice: &'a Party,
    messenger: Messenger<'a, Watched>,
    inbox:
        crate::Receiver<'a, <Watched as NodeConnector>::Own, <Watched as NodeConnector>::Outbound>,
    card: ContactCard,
    network: SdkNetworkId,
    account: SdkAccountId,
    mesh: Mesh,
    directory: Arc<std::sync::Mutex<MemoryDirectory>>,
    /// How many more directory connections open (`usize::MAX`: no limit).
    directory_budget: Arc<AtomicUsize>,
    clock: ManualClock,
}

impl<'a> Chat<'a> {
    async fn open(
        alice: &'a Party,
        bob: &Party,
        node: OneNode,
        card: ContactCard,
        roles: &NodeRoles,
        clock: &ManualClock,
    ) -> Self {
        let (mesh, directory) = (node.mesh.clone(), Arc::clone(&node.directory));
        let directory_budget = Arc::new(AtomicUsize::new(usize::MAX));
        let watched = Watched {
            node,
            reads: Arc::new(AtomicUsize::new(0)),
            directory_up: Arc::new(AtomicBool::new(true)),
            directory_budget: Arc::clone(&directory_budget),
            post: OwnPost::default(),
        };
        let messenger =
            Messenger::new(watched, &alice.profile, Arc::new(clock.wall_clock())).unwrap();
        let network = SdkNetworkId::from_proto(public());
        let inbox = messenger.publish_inbox(&network, roles).await.unwrap();
        Self {
            alice,
            messenger,
            inbox,
            account: SdkAccountId::from_crypto(bob.account_id()),
            card,
            network,
            mesh,
            directory,
            directory_budget,
            clock: clock.clone(),
        }
    }

    /// The outcome of a text for Bob's one device, and the id of its copy.
    async fn say(&mut self, text: &str) -> (Delivery, MessageId) {
        let sent = self
            .messenger
            .send(&mut self.inbox, &self.card, &self.network, text.as_bytes())
            .await
            .unwrap();
        let [(_, delivery)] = sent.devices() else {
            panic!("one device: {sent:?}");
        };
        assert_eq!(sent.copies().len(), 1, "one copy for the device");
        (delivery.clone(), sent.copies()[0].id)
    }

    async fn resend(&mut self) -> ResendReport {
        self.messenger
            .resend_queued(&mut self.inbox, &self.account, &self.card, &self.network)
            .await
            .unwrap()
    }

    fn state(&self, id: &MessageId) -> DeliveryState {
        self.messenger.outbox_state(id).unwrap().unwrap()
    }

    fn core(&self, id: &MessageId) -> CoreState {
        self.alice
            .profile
            .copy_state(&id.to_core())
            .unwrap()
            .unwrap()
    }

    /// The requests that carry a message or ask the directory: intros, `Put`s and fetches.
    fn requests(&self) -> usize {
        self.mesh.intro_attempts()
            + self.mesh.all_put_attempts()
            + self.directory.lock().unwrap().requests.len()
    }
}

fn one_node() -> NodeRoles {
    NodeRoles::choose(&[node_address(1)]).unwrap()
}

/// The counts of a report: sent, still queued, failed.
fn counts(report: &ResendReport) -> (usize, usize, usize) {
    (report.sent(), report.still_queued(), report.failed())
}

/// The texts of `blobs`, as Bob reads them one after the other.
fn read_by(bob: &Party, blobs: &[Vec<u8>]) -> Vec<String> {
    blobs
        .iter()
        .map(|blob| String::from_utf8(open(bob, blob).unwrap().as_slice().to_vec()).unwrap())
        .collect()
}

fn stored_intro_blobs(mesh: &Mesh) -> Vec<Vec<u8>> {
    mesh.stored_intros()
        .into_iter()
        .map(|intro| intro.blob)
        .collect()
}

fn texts(numbers: std::ops::RangeInclusive<usize>) -> Vec<String> {
    numbers.map(|number| format!("text {number}")).collect()
}

/// Eight texts in a row: the node has five tickets, so the last three wait.
async fn eight_texts(chat: &mut Chat<'_>) -> Vec<MessageId> {
    chat.mesh
        .answer_intros((0..5).map(|_| Ok(())).chain((0..3).map(|_| no_ticket())));
    let mut ids = Vec::new();
    for (index, text) in texts(1..=8).iter().enumerate() {
        let (delivery, id) = chat.say(text).await;
        let expected = if index < 5 {
            Delivery::Intro
        } else {
            Delivery::Queued
        };
        assert_eq!(delivery, expected, "{text}");
        ids.push(id);
    }
    ids
}

#[tokio::test]
async fn eight_texts_in_a_row_with_no_answer_are_never_not_delivered() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;

    let ids = eight_texts(&mut chat).await;

    for (index, id) in ids.iter().enumerate() {
        let expected = if index < 5 {
            DeliveryState::Sent
        } else {
            DeliveryState::Queued
        };
        assert_eq!(chat.state(id), expected, "text {}", index + 1);
    }
    chat.clock.advance(LONGEST_WAIT);

    let report = chat.resend().await;

    assert_eq!(counts(&report), (3, 0, 0));
    assert_eq!(report.to_send(), 0);
    assert!(ids.iter().all(|id| chat.state(id) == DeliveryState::Sent));
    assert_eq!(
        read_by(&bob, &stored_intro_blobs(&chat.mesh)),
        texts(1..=8),
        "each once, in the order they were typed"
    );
}

#[tokio::test]
async fn a_full_queue_and_a_refused_ticket_look_the_same_to_the_caller() {
    let mut seen = Vec::new();
    for answer in [refusal(), no_ticket(), no_room()] {
        let clock = start();
        let (alice, bob, node) = parties(&clock).await;
        node.mesh.answer_intros([answer]);
        let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;

        let (delivery, id) = chat.say("to bob").await;

        seen.push((delivery, chat.state(&id)));
    }

    let silent = (Delivery::Queued, DeliveryState::Queued);
    assert_eq!(seen, [silent.clone(), silent.clone(), silent]);
}

/// The card whose intro nodes are 2 and 3.
fn card_of_two_intro_nodes(bob: &Party) -> ContactCard {
    ContactCard::new_crypto(
        &bob.account_id(),
        &[node_address(1), node_address(2), node_address(3)],
    )
    .unwrap()
}

#[tokio::test]
async fn a_node_with_no_ticket_passes_the_text_to_the_next_node_under_one_id() {
    for (answers, delivery, state) in [
        (
            [no_ticket(), Ok(())],
            Delivery::Intro,
            CoreState::AwaitingAck(Round::First),
        ),
        (
            [no_ticket(), no_room()],
            Delivery::Queued,
            CoreState::Queued(CopyKind::Message(Round::First)),
        ),
    ] {
        let clock = start();
        let (alice, bob, node) = parties(&clock).await;
        node.mesh.answer_intros(answers);
        let card = card_of_two_intro_nodes(&bob);
        let mut chat = Chat::open(&alice, &bob, node, card, &one_node(), &clock).await;

        let (reported, id) = chat.say("to bob").await;

        assert_eq!(reported, delivery);
        assert_eq!(chat.core(&id), state);
        assert_eq!(
            chat.mesh.intro_addresses(),
            [node_address(2), node_address(3)]
        );
        assert_eq!(
            finished(&alice, &bob),
            [],
            "the copy of the first node ended nothing"
        );
        let waiting = alice
            .profile
            .queue_head(&address_of(&bob), &OwnMailboxes::unread())
            .unwrap();
        assert_eq!(waiting.is_some(), delivery == Delivery::Queued);
        if let Some(copy) = waiting {
            assert_eq!(copy.id(), &id.to_core());
            assert!(
                matches!(copy.route(), Route::Intro { custodian } if *custodian == fixed_peer_id(3).to_bytes()),
                "bound to the last node it was sealed for"
            );
        }
    }
}

/// The finished records of the copies of `alice` for the device of `bob`.
fn finished(alice: &Party, bob: &Party) -> Vec<CoreState> {
    alice
        .profile
        .finished_states_for_test(&address_of(bob))
        .unwrap()
}

/// The rows of the conversation of `alice` with `bob`.
fn history_rows(alice: &Party, bob: &Party) -> usize {
    let page = alice.profile.history_page(&bob.account_id(), None, 10);
    page.unwrap().messages().len()
}

#[tokio::test]
async fn a_first_text_one_node_refuses_for_good_goes_to_the_next_node_under_one_id() {
    for refusal in [IntroSendError::PutRefused, IntroSendError::BlobSizeRefused] {
        let clock = start();
        let (alice, bob, node) = parties(&clock).await;
        node.mesh.answer_intros([Err(refusal), Ok(())]);
        let card = card_of_two_intro_nodes(&bob);
        let mut chat = Chat::open(&alice, &bob, node, card, &one_node(), &clock).await;

        let (delivery, id) = chat.say("to bob").await;

        assert_eq!(delivery, Delivery::Intro);
        assert_eq!(chat.core(&id), CoreState::AwaitingAck(Round::First));
        assert_eq!(
            chat.mesh.intro_addresses(),
            [node_address(2), node_address(3)]
        );
        assert_eq!(history_rows(&alice, &bob), 1);
        assert_eq!(finished(&alice, &bob), [], "the refusal ended nothing");
    }
}

#[tokio::test]
async fn a_first_text_every_node_refuses_for_good_ends_as_unreachable() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    node.mesh.answer_intros([
        Err(IntroSendError::PutRefused),
        Err(IntroSendError::PutRefused),
    ]);
    let card = card_of_two_intro_nodes(&bob);
    let mut chat = Chat::open(&alice, &bob, node, card, &one_node(), &clock).await;

    let (delivery, id) = chat.say("to bob").await;

    assert!(matches!(delivery, Delivery::Unreachable(_)), "{delivery:?}");
    assert_eq!(chat.mesh.intro_attempts(), 2, "each node was asked once");
    let ended = CoreState::Failed(CoreFailure::Unreachable);
    assert_eq!(chat.core(&id), ended);
    assert_eq!(finished(&alice, &bob), [ended], "one copy ended, once");
    assert_eq!(history_rows(&alice, &bob), 1);
}

#[tokio::test]
async fn the_answer_of_the_last_node_a_text_was_sealed_for_decides() {
    let refused = || Err(IntroSendError::PutRefused);
    let queued = CoreState::Queued(CopyKind::Message(Round::First));
    let ended = CoreState::Failed(CoreFailure::Unreachable);
    // `connections`: the directory connections that open, of the list and of each seal.
    for (what, answers, connections, state) in [
        (
            "the second has no ticket",
            vec![refused(), no_ticket()],
            usize::MAX,
            queued,
        ),
        (
            "the second refuses",
            vec![no_ticket(), refused()],
            usize::MAX,
            ended,
        ),
        ("the second is not reached", vec![refused()], 2, ended),
    ] {
        let clock = start();
        let (alice, bob, node) = parties(&clock).await;
        let asked = answers.len();
        node.mesh.answer_intros(answers);
        let card = card_of_two_intro_nodes(&bob);
        let mut chat = Chat::open(&alice, &bob, node, card, &one_node(), &clock).await;
        chat.directory_budget.store(connections, Ordering::SeqCst);

        let (delivery, id) = chat.say("to bob").await;

        assert_eq!(chat.core(&id), state, "{what}: {delivery:?}");
        assert_eq!(delivery == Delivery::Queued, state == queued, "{what}");
        assert_eq!(
            matches!(delivery, Delivery::Unreachable(_)),
            state == ended,
            "{what}"
        );
        assert_eq!(chat.mesh.intro_attempts(), asked, "{what}");
    }
}

#[tokio::test]
async fn a_refused_ticket_in_the_drain_keeps_the_copy_until_its_age_limit() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    node.mesh.answer_intros([no_ticket(), no_ticket()]);
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
    let (delivery, id) = chat.say("to bob").await;
    assert_eq!(delivery, Delivery::Queued);

    let report = chat.resend().await;

    assert_eq!(counts(&report), (0, 1, 0));
    assert_eq!(chat.state(&id), DeliveryState::Queued);
    let now = clock.now();
    let next = report.next_attempt().unwrap();
    assert!(
        next > now && next <= now + Duration::from_secs(30),
        "the first wait of an address: {next:?} after {now:?}"
    );
    let requests = chat.requests();
    let at_once = chat.resend().await;
    assert_eq!(counts(&at_once), (0, 0, 0));
    assert_eq!(chat.requests(), requests, "the address waits");
    chat.clock
        .advance(alice.profile.outbox_settings().max_age());

    let ended = chat.resend().await;

    assert_eq!(counts(&ended), (0, 0, 1));
    assert_eq!(
        chat.state(&id),
        DeliveryState::Failed(FailedReason::Expired)
    );
    assert_eq!(
        chat.requests(),
        requests,
        "the age limit comes before any node"
    );
}

/// Alice's rows of the outbox, in the order of the queue.
fn queued_rows(alice: &Party) -> Vec<Vec<u8>> {
    let database = &alice.profile.database;
    let mut names = database.names_with_prefix("outbox.q.v1.").unwrap();
    names.sort();
    names
        .iter()
        .map(|name| database.get(name).unwrap().unwrap().to_vec())
        .collect()
}

#[tokio::test]
async fn waiting_first_texts_go_by_put_in_order_once_a_grant_is_held() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
    let ids = eight_texts(&mut chat).await;
    let waiting = queued_rows(&alice);
    assert_eq!(waiting.len(), 3);
    keep_grant_of(&alice, &bob);
    let intros = chat.mesh.intro_attempts();

    let (delivery, ninth) = chat.say("text 9").await;

    assert_eq!(delivery, Delivery::Put);
    assert_eq!(chat.mesh.intro_attempts(), intros, "no intro node is asked");
    let put = chat.mesh.stored_in(BOB_MAILBOX);
    assert_eq!(put.len(), 4);
    for (row, blob) in waiting.iter().zip(&put) {
        assert!(
            row.windows(blob.len()).any(|bytes| bytes == blob),
            "the bytes that were stored are the ones that went"
        );
    }
    let mut blobs = stored_intro_blobs(&chat.mesh);
    blobs.extend(put);
    assert_eq!(read_by(&bob, &blobs), texts(1..=9));
    assert!(
        ids.iter()
            .chain([&ninth])
            .all(|id| chat.state(id) == DeliveryState::Sent)
    );
}

/// Alice's first text waits for a ticket, then she holds Bob's grant.
async fn one_waiting_text_and_a_grant<'a>(
    alice: &'a Party,
    bob: &Party,
    node: OneNode,
    clock: &ManualClock,
) -> (Chat<'a>, MessageId) {
    node.mesh.answer_intros([no_ticket()]);
    let mut chat = Chat::open(alice, bob, node, card_at(bob, 1), &one_node(), clock).await;
    let (delivery, id) = chat.say("to bob").await;
    assert_eq!(delivery, Delivery::Queued);
    keep_grant_of(alice, bob);
    (chat, id)
}

#[tokio::test]
async fn a_waiting_first_text_whose_put_is_denied_goes_to_its_intro_node() {
    for (answer, expected, state) in [
        (Ok(()), (1, 0, 0), DeliveryState::Sent),
        (no_ticket(), (0, 1, 0), DeliveryState::Queued),
    ] {
        let clock = start();
        let (alice, bob, node) = parties(&clock).await;
        let (mut chat, id) = one_waiting_text_and_a_grant(&alice, &bob, node, &clock).await;
        chat.mesh.answer_puts([Err(DENIED)]);
        chat.mesh.answer_intros([answer]);

        let report = chat.resend().await;

        assert_eq!(counts(&report), expected);
        assert_eq!(chat.state(&id), state);
        assert_eq!(chat.mesh.put_attempts(BOB_MAILBOX), 1);
        assert_eq!(chat.mesh.intro_attempts(), 2, "the send and the resend");
    }
}

#[tokio::test]
async fn a_waiting_first_text_whose_put_gets_no_answer_waits_and_asks_no_intro_node() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let (mut chat, id) = one_waiting_text_and_a_grant(&alice, &bob, node, &clock).await;
    chat.mesh.answer_puts([Err(TransportError::TimedOut)]);

    let report = chat.resend().await;

    assert_eq!(counts(&report), (0, 1, 0));
    assert_eq!(chat.state(&id), DeliveryState::Queued);
    assert_eq!(chat.mesh.intro_attempts(), 1, "only the first send");
}

/// Alice's session with Bob is two-way: her next text starts no session.
async fn answered_chat<'a>(
    alice: &'a Party,
    records: &mut DirectoryClient<MemoryDirectory>,
    bob: &Party,
    node: OneNode,
    clock: &ManualClock,
) -> Chat<'a> {
    let mut chat = Chat::open(alice, bob, node, card_at(bob, 1), &one_node(), clock).await;
    assert_eq!(chat.say("text 1").await.0, Delivery::Intro);
    assert_eq!(read_by(bob, &stored_intro_blobs(&chat.mesh)), texts(1..=1));
    let reply = send_through(bob, records, alice, b"a reply").await.unwrap();
    assert_eq!(open(alice, &reply).unwrap().as_slice(), b"a reply");
    chat
}

#[tokio::test]
async fn a_waiting_copy_that_starts_no_session_is_never_put() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let mut records = records_of(&mut alice);
    let mut chat = answered_chat(&alice, &mut records, &bob, node, &clock).await;
    chat.mesh.answer_intros([no_ticket(), no_ticket()]);
    let (delivery, waiting) = chat.say("text 2").await;
    assert_eq!(delivery, Delivery::Queued, "no grant is held yet");
    keep_grant_of(&alice, &bob);

    let report = chat.resend().await;

    assert_eq!(counts(&report), (0, 0, 1));
    assert_eq!(chat.mesh.all_put_attempts(), 0);
    assert_eq!(
        chat.core(&waiting),
        CoreState::Failed(CoreFailure::Unreachable)
    );
}

#[tokio::test]
async fn a_text_behind_a_waiting_copy_that_starts_no_session_takes_the_intro_queue() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let mut records = records_of(&mut alice);
    let mut chat = answered_chat(&alice, &mut records, &bob, node, &clock).await;
    chat.mesh.answer_intros([no_ticket()]);
    let (_, waiting) = chat.say("text 2").await;
    keep_grant_of(&alice, &bob);

    let (delivery, _) = chat.say("text 3").await;

    assert_eq!(delivery, Delivery::Intro);
    assert_eq!(chat.state(&waiting), DeliveryState::Sent);
    let read: Vec<String> = stored_intro_blobs(&chat.mesh)[1..]
        .iter()
        .map(|blob| {
            let mut inbox = bob.profile.inbox(super::clock());
            let (received, _) = inbox
                .read_from(&bob.account, blob, BlobSource::IntroQueue)
                .unwrap();
            String::from_utf8(received.as_slice().to_vec()).unwrap()
        })
        .collect();
    assert_eq!(read, texts(2..=3));
    let [put] = &chat.mesh.stored_in(BOB_MAILBOX)[..] else {
        panic!("one copy is put");
    };
    assert!(
        matches!(*open(&bob, put).unwrap(), Received::Control),
        "only the acknowledgement of the reply goes to the mailbox"
    );
}

#[tokio::test]
async fn a_withheld_grant_leaves_the_waiting_first_text_to_the_intro_queue() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    node.mesh
        .answer_intros([no_ticket(), no_ticket(), no_ticket()]);
    let own_mailbox_node = 5;
    let split = NodeRoles::choose(&[node_address(own_mailbox_node), node_address(2)]).unwrap();
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 2), &split, &clock).await;
    let (_, first) = chat.say("text 1").await;
    keep_grant_at(&alice, &bob, own_mailbox_node, 1);

    let (behind, second) = chat.say("text 2").await;
    let report = chat.resend().await;

    assert_eq!(behind, Delivery::Queued);
    assert_eq!(counts(&report), (0, 0, 0), "the address waits");
    assert_eq!(chat.mesh.all_put_attempts(), 0);
    assert_eq!(chat.state(&first), DeliveryState::Queued);
    assert_eq!(chat.state(&second), DeliveryState::Queued);
    chat.clock.advance(LONGEST_WAIT);
    assert_eq!(counts(&chat.resend().await), (0, 1, 0));
    assert_eq!(chat.state(&first), DeliveryState::Queued);
    assert_eq!(chat.mesh.all_put_attempts(), 0);
}
