// SPDX-License-Identifier: AGPL-3.0-only
//! A copy that waits for the intro queue and the nodes of the target (ADR 0021 section 2.6.2,
//! rules 6, 9 and 10): the same bytes go to one node after another, a text behind it takes the
//! same order, a refusal ends it only when every node gave one, a text that a grant can serve is
//! sealed once for the mailbox, and a copy that takes the place of another keeps its turn. The
//! nodes are the mesh double; the keys, sessions and records are real.

use std::{sync::atomic::Ordering, time::Duration};

use pigeon_core::outbox::state::{
    CopyKind, DeliveryState as CoreState, FailureReason as CoreFailure, Round,
};
use pigeon_store::outbox::Route;

use super::{
    history::OneNode,
    outbox::address_of,
    outbox_paths::{DENIED, keep_grant_at, keep_grant_of},
    outbox_resend::{card_at, node_address, refusal},
    pending_order::{AT_THE_INTRO, removal_at, watched_at_the_intro},
    pending_scene::{Kept, two_devices},
    refused_ticket::{
        BOB_MAILBOX, Chat, LONGEST_WAIT, answered_chat, card_of_two_intro_nodes, counts, finished,
        no_room, no_ticket, one_node, queued_rows, read_by, stored_intro_blobs, texts,
    },
    reseal::{parties, records_of, start},
    send_conflict::OtherHandle,
    *,
};
use crate::{
    DeliveryState, FailedReason, Messenger, NodeRoles,
    error::{IntroSendError, TransportError},
    hook_slot::{self, Hook},
    messenger::Delivery,
    profile::sessions::device_send::test_hook,
    test_support::mesh::Mesh,
};

const WAITING: CoreState = CoreState::Queued(CopyKind::Message(Round::First));

fn refused() -> Result<(), IntroSendError> {
    Err(IntroSendError::PutRefused)
}

/// Whether the outbox row `row` holds exactly the bytes `blob`.
fn holds(row: &[u8], blob: &[u8]) -> bool {
    row.windows(blob.len()).any(|bytes| bytes == blob)
}

/// The addresses of the nodes that were asked to take an intro after the first `before` of them.
fn asked_since(mesh: &Mesh, before: usize) -> Vec<String> {
    mesh.intro_addresses().split_off(before)
}

#[tokio::test]
async fn a_waiting_intro_copy_goes_to_the_node_of_the_new_card_before_later_texts() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    node.mesh.answer_intros([refusal(), refusal()]);
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
    let (head, first) = chat.say("text 1").await;
    let (behind, second) = chat.say("text 2").await;
    assert_eq!((head, behind), (Delivery::Queued, Delivery::Queued));
    let rows = queued_rows(&alice);
    let before = chat.mesh.intro_attempts();
    chat.card = card_at(&bob, 2);
    chat.clock.advance(LONGEST_WAIT);

    let report = chat.resend().await;

    assert_eq!(counts(&report), (2, 0, 0));
    assert_eq!(
        asked_since(&chat.mesh, before),
        [node_address(2), node_address(2)],
        "a node that the card does not name any more is not asked"
    );
    let blobs = stored_intro_blobs(&chat.mesh);
    assert_eq!(blobs.len(), 2);
    for (row, blob) in rows.iter().zip(&blobs) {
        assert!(holds(row, blob), "the bytes that were stored, no new seal");
    }
    assert_eq!(read_by(&bob, &blobs), texts(1..=2));
    for id in [first, second] {
        assert_eq!(chat.state(&id), DeliveryState::Sent);
    }
}

#[tokio::test]
async fn a_second_device_does_not_get_ahead_of_a_waiting_one() {
    let clock = start();
    let (alice, bob, second, node, second_directory) = two_devices(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    // The resolution and the seal of device 1 connect; device 2 finds no node and its text is kept
    // until the node serves its bundle.
    run.directory_budget.store(2, Ordering::SeqCst);
    run.send(b"text 1").await.unwrap();
    run.directory_budget.store(usize::MAX, Ordering::SeqCst);
    run.swap_directory(second_directory);
    run.pass(LONGEST_WAIT);
    run.resend().await.unwrap();
    assert_eq!(
        run.mesh.stored_intros().len(),
        2,
        "one copy for each device"
    );
    // The first device waits, the second one has its copy; the next text finds the same nodes.
    for text in [&b"text 2"[..], b"text 3"] {
        run.mesh.answer_intros([refusal(), Ok(())]);
        run.send(text).await.unwrap();
    }
    run.card = card_at(&bob, 2);
    run.pass(LONGEST_WAIT);

    let report = run.resend().await.unwrap();

    assert_eq!((report.sent(), report.to_send()), (2, 0), "{report:?}");
    for (party, device) in [(&bob, 1), (&second, 2)] {
        let blobs: Vec<Vec<u8>> = run
            .mesh
            .stored_intros()
            .into_iter()
            .filter(|intro| intro.device_id == device)
            .map(|intro| intro.blob)
            .collect();
        assert_eq!(read_by(party, &blobs), texts(1..=3), "device {device}");
    }
}

/// Alice's text for Bob waits, bound to the last of the two intro nodes of his card (node 3), and
/// the wait of its address is over.
async fn waiting_at_two_nodes(chat: &mut Chat<'_>) -> crate::messenger::MessageId {
    chat.mesh.answer_intros([no_ticket(), no_ticket()]);
    let (delivery, id) = chat.say("text 1").await;
    assert_eq!(delivery, Delivery::Queued);
    chat.clock.advance(LONGEST_WAIT);
    id
}

#[tokio::test]
async fn the_node_of_the_row_is_asked_first() {
    for (answers, asked) in [
        (vec![Ok(())], vec![3]),
        (vec![no_ticket(), Ok(())], vec![3, 2]),
        (vec![no_room(), Ok(())], vec![3, 2]),
    ] {
        let clock = start();
        let (alice, bob, node) = parties(&clock).await;
        let card = card_of_two_intro_nodes(&bob);
        let mut chat = Chat::open(&alice, &bob, node, card, &one_node(), &clock).await;
        let id = waiting_at_two_nodes(&mut chat).await;
        let before = chat.mesh.intro_attempts();
        chat.mesh.answer_intros(answers);

        let report = chat.resend().await;

        assert_eq!(counts(&report), (1, 0, 0));
        assert_eq!(chat.state(&id), DeliveryState::Sent);
        let asked: Vec<String> = asked.into_iter().map(node_address).collect();
        assert_eq!(asked_since(&chat.mesh, before), asked, "each node once");
    }
}

#[tokio::test]
async fn a_dead_named_node_passes_the_copy_to_the_next() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let card = card_of_two_intro_nodes(&bob);
    let mut chat = Chat::open(&alice, &bob, node, card, &one_node(), &clock).await;
    let id = waiting_at_two_nodes(&mut chat).await;
    let rows = queued_rows(&alice);
    chat.mesh.silence(&node_address(3));

    let report = chat.resend().await;

    assert_eq!(counts(&report), (1, 0, 0));
    assert_eq!(chat.state(&id), DeliveryState::Sent);
    let [taken] = &stored_intro_blobs(&chat.mesh)[..] else {
        panic!("one node took it");
    };
    assert!(holds(&rows[0], taken));
}

#[tokio::test]
async fn a_refusal_by_another_node_ends_nothing() {
    for first in [no_ticket(), no_room(), refusal()] {
        let clock = start();
        let (alice, bob, node) = parties(&clock).await;
        let card = card_of_two_intro_nodes(&bob);
        let mut chat = Chat::open(&alice, &bob, node, card, &one_node(), &clock).await;
        let id = waiting_at_two_nodes(&mut chat).await;
        let rows = queued_rows(&alice);
        chat.mesh.answer_intros([first, refused()]);

        let report = chat.resend().await;

        assert_eq!(counts(&report), (0, 1, 0));
        assert_eq!(chat.core(&id), WAITING);
        assert!(queued_rows(&alice) == rows, "the row is unchanged");
        // Control: when every node refuses it for good, the copy ends.
        chat.clock.advance(LONGEST_WAIT);
        chat.mesh.answer_intros([refused(), refused()]);
        assert_eq!(counts(&chat.resend().await), (0, 0, 1));
        assert_eq!(chat.core(&id), CoreState::Failed(CoreFailure::Unreachable));
    }
}

#[tokio::test]
async fn a_refusal_ends_a_first_text_only_when_every_node_gave_one() {
    // `connections`: the directory connections that open, of the list and of each seal.
    for (what, answers, connections) in [
        ("the second has no ticket", vec![refused(), no_ticket()], 9),
        ("the first has no ticket", vec![no_ticket(), refused()], 9),
        ("the second is not reached", vec![refused()], 2),
    ] {
        let clock = start();
        let (alice, bob, node) = parties(&clock).await;
        let asked = answers.len();
        node.mesh.answer_intros(answers);
        let card = card_of_two_intro_nodes(&bob);
        let mut chat = Chat::open(&alice, &bob, node, card, &one_node(), &clock).await;
        chat.directory_budget.store(connections, Ordering::SeqCst);

        let (delivery, id) = chat.say("text 1").await;

        assert_eq!(delivery, Delivery::Queued, "{what}");
        assert_eq!(chat.core(&id), WAITING, "{what}");
        assert_eq!(chat.mesh.intro_attempts(), asked, "{what}");
        assert_eq!(finished(&alice, &bob), [], "{what}");
    }
}

#[tokio::test]
async fn a_text_behind_an_intro_copy_is_sealed_with_the_next_node_when_the_first_is_down() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let card = card_of_two_intro_nodes(&bob);
    let mut chat = Chat::open(&alice, &bob, node, card, &one_node(), &clock).await;
    let first = waiting_at_two_nodes(&mut chat).await;
    chat.mesh.silence(&node_address(3));
    let before = chat.mesh.intro_attempts();

    let (delivery, second) = chat.say("text 2").await;

    assert_eq!(delivery, Delivery::Intro);
    assert_eq!(
        asked_since(&chat.mesh, before),
        [node_address(2), node_address(2)]
    );
    assert_eq!(read_by(&bob, &stored_intro_blobs(&chat.mesh)), texts(1..=2));
    for id in [first, second] {
        assert_eq!(chat.state(&id), DeliveryState::Sent);
    }
}

#[tokio::test]
async fn a_grant_is_tried_first_and_then_every_node() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let card = card_of_two_intro_nodes(&bob);
    let mut chat = Chat::open(&alice, &bob, node, card, &one_node(), &clock).await;
    let id = waiting_at_two_nodes(&mut chat).await;
    keep_grant_of(&alice, &bob);
    let before = chat.mesh.intro_attempts();
    chat.mesh.answer_puts([Err(DENIED)]);
    chat.mesh.answer_intros([no_ticket(), Ok(())]);

    let report = chat.resend().await;

    assert_eq!(counts(&report), (1, 0, 0));
    assert_eq!(chat.state(&id), DeliveryState::Sent);
    assert_eq!(chat.mesh.put_attempts(BOB_MAILBOX), 1);
    assert_eq!(
        asked_since(&chat.mesh, before),
        [node_address(3), node_address(2)]
    );
}

/// Alice's session with Bob is two-way, her next text waits because no node had a ticket, and then
/// she holds Bob's grant. The chat has the card of two intro nodes.
async fn a_waiting_text_that_starts_no_session<'a>(
    alice: &'a Party,
    records: &mut DirectoryClient<MemoryDirectory>,
    bob: &Party,
    node: OneNode,
    clock: &pigeon_platform::clock::ManualClock,
) -> (Chat<'a>, crate::messenger::MessageId) {
    let mut chat = answered_chat(alice, records, bob, node, clock).await;
    chat.card = card_of_two_intro_nodes(bob);
    chat.mesh.answer_intros([no_ticket(), no_ticket()]);
    let (delivery, id) = chat.say("text 2").await;
    assert_eq!(delivery, Delivery::Queued, "no grant is held yet");
    keep_grant_of(alice, bob);
    (chat, id)
}

/// The texts of the blobs that nodes stored in the mailbox of Bob's grant, as he reads them; the
/// control messages among them are left out.
fn texts_put(chat: &Chat<'_>, bob: &Party) -> Vec<String> {
    chat.mesh
        .stored_in(BOB_MAILBOX)
        .iter()
        .filter_map(|blob| {
            let read = open(bob, blob).unwrap();
            (!matches!(*read, Received::Control))
                .then(|| String::from_utf8(read.as_slice().to_vec()).unwrap())
        })
        .collect()
}

#[tokio::test]
async fn every_node_is_asked_before_a_text_that_starts_no_session_goes_to_the_mailbox() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let mut records = records_of(&mut alice);
    let (mut chat, id) =
        a_waiting_text_that_starts_no_session(&alice, &mut records, &bob, node, &clock).await;
    let before = chat.mesh.intro_attempts();
    chat.mesh.answer_intros([no_ticket(), Ok(())]);

    let report = chat.resend().await;

    assert_eq!(counts(&report), (1, 0, 0));
    assert_eq!(chat.state(&id), DeliveryState::Sent);
    assert_eq!(
        asked_since(&chat.mesh, before),
        [node_address(3), node_address(2)]
    );
    assert_eq!(chat.mesh.all_put_attempts(), 0, "a node took it");
}

#[tokio::test]
async fn a_text_no_node_has_a_ticket_for_goes_once_to_the_mailbox_of_a_held_grant() {
    for answers in [
        [no_ticket(), no_room()],
        [refusal(), no_ticket()],
        [refused(), refused()],
    ] {
        let clock = start();
        let (mut alice, bob, node) = parties(&clock).await;
        let mut records = records_of(&mut alice);
        let (mut chat, id) =
            a_waiting_text_that_starts_no_session(&alice, &mut records, &bob, node, &clock).await;
        chat.mesh.answer_intros(answers);
        chat.mesh
            .answer_puts([Err(TransportError::TimedOut), Err(TransportError::TimedOut)]);

        let unanswered = chat.resend().await;

        assert_eq!(counts(&unanswered), (0, 1, 0), "the node did not answer");
        let sealed = queued_rows(&alice);
        let head = alice
            .profile
            .queue_head(&address_of(&bob), &OwnMailboxes::unread(b"public"))
            .unwrap()
            .unwrap();
        assert_eq!(head.id(), &id.to_core(), "the same message");
        assert!(matches!(head.route(), Route::Mailbox { .. }));
        let intros = chat.mesh.intro_attempts();
        chat.clock.advance(LONGEST_WAIT);
        assert_eq!(counts(&chat.resend().await), (0, 1, 0));
        assert!(
            holds_all(&queued_rows(&alice), &sealed),
            "nothing is sealed again"
        );
        chat.clock.advance(LONGEST_WAIT);
        assert_eq!(chat.resend().await.failed(), 0);

        assert_eq!(texts_put(&chat, &bob), ["text 2"], "once");
        assert_eq!(chat.state(&id), DeliveryState::Sent);
        assert_eq!(chat.mesh.intro_attempts(), intros, "no intro node again");
    }
}

/// Whether every row of `held` is among `rows`.
fn holds_all(rows: &[Vec<u8>], held: &[Vec<u8>]) -> bool {
    held.iter().all(|row| rows.contains(row))
}

/// Nothing answered: neither an intro node nor the grant says that the text cannot go.
#[tokio::test]
async fn a_text_whose_nodes_are_silent_waits_though_a_grant_is_held() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let mut records = records_of(&mut alice);
    let (mut chat, id) =
        a_waiting_text_that_starts_no_session(&alice, &mut records, &bob, node, &clock).await;
    chat.mesh.answer_intros([refusal(), refused()]);
    let rows = queued_rows(&alice);

    let report = chat.resend().await;

    assert_eq!(counts(&report), (0, 1, 0));
    assert_eq!(chat.core(&id), WAITING);
    assert!(holds_all(&queued_rows(&alice), &rows));
    assert_eq!(chat.mesh.all_put_attempts(), 0);
}

/// Another handle of the profile of `alice` that seals for Bob before each commit of a send, so that
/// no seal of the send is stored.
fn no_seal_is_stored(alice: &Party, bob: &Party) -> impl Sized + use<> {
    let other = OtherHandle::of(alice, bob);
    test_hook::set(move || {
        other.seal(b"another send");
    })
}

#[tokio::test]
async fn a_text_whose_seal_for_the_mailbox_fails_waits_as_it_was() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let mut records = records_of(&mut alice);
    let (mut chat, id) =
        a_waiting_text_that_starts_no_session(&alice, &mut records, &bob, node, &clock).await;
    chat.mesh.answer_intros([no_ticket(), no_ticket()]);
    let rows = queued_rows(&alice);
    let hook = no_seal_is_stored(&alice, &bob);

    let report = chat.resend().await;
    drop(hook);

    assert_eq!(counts(&report), (0, 1, 0));
    assert_eq!(chat.core(&id), WAITING);
    assert!(holds_all(&queued_rows(&alice), &rows));
    assert_eq!(chat.mesh.all_put_attempts(), 0);
}

/// The end is no failure of the seal, after which the text would wait for its next try.
#[tokio::test]
async fn a_text_whose_seal_for_the_mailbox_finds_the_work_ended_is_answered_with_that_end() {
    for ended in [SdkError::OwnDeviceRemoved, SdkError::NetworkNotInUse] {
        let clock = start();
        let (mut alice, bob, node) = parties(&clock).await;
        let mut records = records_of(&mut alice);
        let (chat, _) =
            a_waiting_text_that_starts_no_session(&alice, &mut records, &bob, node, &clock).await;
        let (mesh, network) = (chat.mesh.clone(), chat.network.clone());
        let node = OneNode {
            directory: Arc::clone(&chat.directory),
            mesh: mesh.clone(),
        };
        let messenger = Messenger::new(
            watched_at_the_intro(node),
            &alice.profile,
            Arc::new(clock.wall_clock()),
        )
        .unwrap();
        let mut inbox = messenger
            .publish_inbox(&network, &one_node())
            .await
            .unwrap();
        mesh.answer_intros([no_ticket(), no_ticket()]);
        let before = mesh.intro_attempts();
        // The last of the two intro nodes is handed the copy: the seal comes next.
        let last = 2;
        let end: Hook = if ended == SdkError::OwnDeviceRemoved {
            Box::new(removal_at(&alice, &bob, last))
        } else {
            let (other, network) = (OtherHandle::of(&alice, &bob), network.clone());
            let mut handed = 0;
            Box::new(move || {
                handed += 1;
                if handed == last {
                    other.profile.end_network(&network, false).unwrap();
                }
            })
        };
        let hook = hook_slot::arm(&AT_THE_INTRO, end);

        let answer = messenger
            .resend_queued(&mut inbox, &chat.account, &chat.card, &network)
            .await;
        drop(hook);

        assert_eq!(mesh.intro_attempts(), before + last, "every node was asked");
        assert_eq!(answer.err(), Some(ended));
        assert_eq!(mesh.all_put_attempts(), 0);
    }
}

#[tokio::test]
async fn a_text_whose_grant_is_refused_waits_when_its_seal_for_the_intro_queue_fails() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
    keep_grant_of(&alice, &bob);
    chat.mesh
        .answer_puts([Err(TransportError::TimedOut), Err(DENIED)]);
    let (delivery, id) = chat.say("text 1").await;
    assert_eq!(delivery, Delivery::Queued);
    chat.clock.advance(LONGEST_WAIT);
    let rows = queued_rows(&alice);
    let hook = no_seal_is_stored(&alice, &bob);

    let report = chat.resend().await;
    drop(hook);

    assert_eq!(counts(&report), (0, 1, 0));
    assert_eq!(chat.core(&id), WAITING);
    assert!(holds_all(&queued_rows(&alice), &rows));
    assert_eq!(chat.mesh.intro_attempts(), 0);
}

#[tokio::test]
async fn a_withheld_text_whose_new_seal_is_not_taken_still_goes_before_the_later_texts() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let own_mailbox_node = 5;
    let split = NodeRoles::choose(&[node_address(own_mailbox_node), node_address(2)]).unwrap();
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 2), &split, &clock).await;
    chat.messenger
        .confirm_senders(&crate::NetworkId::public(), &chat.card)
        .await
        .unwrap();
    keep_grant_of(&alice, &bob);
    chat.mesh
        .answer_puts([Err(TransportError::TimedOut), Err(TransportError::TimedOut)]);
    for text in texts(1..=2) {
        assert_eq!(chat.say(&text).await.0, Delivery::Queued);
    }
    keep_grant_at(&alice, &bob, own_mailbox_node, 2);
    chat.clock.advance(LONGEST_WAIT);
    chat.mesh.answer_intros([refusal()]);
    assert_eq!(counts(&chat.resend().await), (0, 1, 0));
    chat.clock.advance(LONGEST_WAIT);

    let report = chat.resend().await;

    assert_eq!(counts(&report), (2, 0, 0));
    assert_eq!(
        read_by(&bob, &stored_intro_blobs(&chat.mesh)),
        texts(1..=2),
        "the text that was sealed again kept its turn"
    );
}

/// The session rows of `party`, by name.
fn session_rows(party: &Party) -> Vec<Vec<u8>> {
    let database = &party.profile.database;
    let names = database.names_with_prefix("session.v1.").unwrap();
    names
        .iter()
        .map(|name| database.get(name).unwrap().unwrap().to_vec())
        .collect()
}

#[tokio::test]
async fn a_failed_attempt_at_another_node_seals_nothing_and_does_not_renew_the_age() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    node.mesh.answer_intros([refusal(), no_ticket()]);
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
    let (_, id) = chat.say("text 1").await;
    let bundles = |chat: &Chat<'_>| {
        let directory = chat.directory.lock().unwrap();
        let bundle =
            |request: &&DirectoryRequest| matches!(request, DirectoryRequest::FetchBundle { .. });
        directory.requests.iter().filter(bundle).count()
    };
    let before = (queued_rows(&alice), session_rows(&alice), bundles(&chat));
    let half_a_second = Duration::from_millis(500);
    let half = alice.profile.outbox_settings().max_age() / 2;
    chat.card = card_at(&bob, 2);
    chat.clock.advance(half);

    let moved = chat.resend().await;

    assert_eq!(counts(&moved), (0, 1, 0));
    let after = (queued_rows(&alice), session_rows(&alice), bundles(&chat));
    assert!(after == before, "the row, the session and the prekeys");
    chat.clock.advance(half + half_a_second);
    let attempts = chat.mesh.intro_attempts();
    assert_eq!(counts(&chat.resend().await), (0, 0, 1));
    assert_eq!(
        chat.state(&id),
        DeliveryState::Failed(FailedReason::Expired)
    );
    assert_eq!(chat.mesh.intro_attempts(), attempts);
}
