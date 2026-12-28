// SPDX-License-Identifier: AGPL-3.0-only
//! A grant that its node refused, or whose address this device may not dial (ADR 0021 section
//! 2.6.2, rule 11): it counts as no grant until its version or its node changes or the profile is
//! opened again, so a copy that waits for it holds back no later text. The nodes are the mesh
//! double; the keys, sessions and records are real.

use pigeon_core::{
    outbox::{
        MessageId as CoreMessageId,
        attempt::Attempt,
        state::{Admission, DeliveryState as CoreState, DropReason, FailureReason as CoreFailure},
    },
    payload::BlobSource,
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::mailbox_v1::ErrorCode;
use pigeon_store::outbox::{QueuedCopy, Route, SealedBlob, enqueue_in};

use super::{
    grants::{grant_only_through, may_grant},
    history::{OneNode, node_of},
    outbox::address_of,
    outbox_paths::{DENIED, keep_grant_at, keep_grant_of, plant_mailbox_copy},
    outbox_resend::card_at,
    refused_ticket::{
        BOB_MAILBOX, Chat, LONGEST_WAIT, answered_chat, counts, no_ticket, one_node, queued_rows,
        read_by, stored_intro_blobs, texts,
    },
    reseal::{parties, records_of, start},
    *,
};
use crate::{
    DeliveryState, error::TransportError, identifiers::AccountId as SdkAccountId,
    linking::InboxOutcome, messenger::Delivery, node_address::ConnectFailure,
    profile::test_mailboxes::register_at_the_test_node, test_network::fixed_peer_id,
};

#[tokio::test]
async fn a_denied_acknowledgement_ends_and_the_text_behind_it_goes_by_the_intro_queue() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
    assert_eq!(chat.say("text 1").await.0, Delivery::Intro);
    keep_grant_of(&alice, &bob);
    let acknowledgement = plant_mailbox_copy(&alice, &bob);
    chat.mesh.answer_puts([Err(DENIED)]);

    let mut ids = Vec::new();
    for text in texts(2..=3) {
        let (delivery, id) = chat.say(&text).await;
        assert_eq!(delivery, Delivery::Intro, "{text}");
        ids.push(id);
    }

    assert_eq!(
        alice
            .profile
            .queue_state(&address_of(&bob), &acknowledgement.id)
            .unwrap(),
        Some(CoreState::Failed(CoreFailure::Unreachable))
    );
    assert_eq!(chat.mesh.put_attempts(BOB_MAILBOX), 1);
    assert_eq!(
        read_by(&bob, &stored_intro_blobs(&chat.mesh)),
        texts(1..=3),
        "each once, in the order they were typed"
    );
    assert!(ids.iter().all(|id| chat.state(id) == DeliveryState::Sent));
}

#[tokio::test]
async fn waiting_texts_whose_grant_is_refused_go_by_the_intro_queue_in_one_resend() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
    assert_eq!(chat.say("text 1").await.0, Delivery::Intro);
    keep_grant_of(&alice, &bob);
    chat.mesh.answer_puts([
        Err(TransportError::TimedOut),
        Err(TransportError::TimedOut),
        Err(DENIED),
    ]);
    for text in texts(2..=3) {
        assert_eq!(chat.say(&text).await.0, Delivery::Queued, "{text}");
    }
    chat.clock.advance(LONGEST_WAIT);

    let report = chat.resend().await;

    assert_eq!(counts(&report), (2, 0, 0));
    assert_eq!(chat.mesh.put_attempts(BOB_MAILBOX), 3);
    assert_eq!(read_by(&bob, &stored_intro_blobs(&chat.mesh)), texts(1..=3));
}

#[tokio::test]
async fn a_refused_grant_is_not_put_again_until_its_version_or_node_changes() {
    for changed_node in [1, 4] {
        let clock = start();
        let (alice, bob, node) = parties(&clock).await;
        let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
        keep_grant_of(&alice, &bob);
        chat.mesh.answer_puts([Err(DENIED)]);

        for text in texts(1..=3) {
            assert_eq!(chat.say(&text).await.0, Delivery::Intro, "{text}");
        }
        assert_eq!(chat.mesh.put_attempts(BOB_MAILBOX), 1, "asked once");
        keep_grant_at(&alice, &bob, changed_node, 2);

        assert_eq!(chat.say("text 4").await.0, Delivery::Put);
        assert_eq!(chat.mesh.put_attempts(BOB_MAILBOX), 2);
    }
}

#[tokio::test]
async fn a_newer_grant_that_the_own_mailbox_holds_is_put_with_after_a_denied_and_refuses_none() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let mut records = records_of(&mut alice);
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
    assert_eq!(chat.say("text 1").await.0, Delivery::Intro);
    assert_eq!(read_by(&bob, &stored_intro_blobs(&chat.mesh)), texts(1..=1));
    may_grant(&bob, &alice);
    let (peer, device) = (alice.account_id(), alice.account.device_id());
    let first = grant_only_through(&bob, &mut records, &peer, device).await;
    chat.post.hold(vec![first.unwrap()]);
    let read = chat.inbox.poll().await.unwrap();
    assert!(matches!(read, Some(InboxOutcome::Control)));
    // Bob moves to a new write key, and the grant that says so is not read yet.
    let mailbox = bob
        .profile
        .mailbox_for_test(&chat.network)
        .unwrap()
        .unwrap();
    bob.profile
        .rotate_mailbox_for_test(&mailbox, &TestClock)
        .unwrap();
    register_at_the_test_node(&bob.profile, &public());
    let second = grant_only_through(&bob, &mut records, &peer, device).await;
    chat.post.hold(vec![second.unwrap()]);
    chat.mesh.answer_puts([Err(DENIED)]);

    for (text, puts) in [("text 2", 2), ("text 3", 3)] {
        assert_eq!(chat.say(text).await.0, Delivery::Put, "{text}");
        assert_eq!(chat.mesh.all_put_attempts(), puts, "{text}");
    }
    assert_eq!(stored_intro_blobs(&chat.mesh).len(), 1, "text 1 alone");
}

#[tokio::test]
async fn a_new_open_tries_a_refused_grant_again() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let again = OneNode {
        directory: Arc::clone(&node.directory),
        mesh: node.mesh.clone(),
    };
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
    keep_grant_of(&alice, &bob);
    chat.mesh.answer_puts([Err(DENIED)]);
    assert_eq!(chat.say("text 1").await.0, Delivery::Intro);
    drop(chat);

    let mut chat = Chat::open(&alice, &bob, again, card_at(&bob, 1), &one_node(), &clock).await;

    assert_eq!(chat.say("text 2").await.0, Delivery::Put);
}

#[tokio::test]
async fn a_put_that_gets_no_answer_refuses_no_grant() {
    for failure in [
        TransportError::TimedOut,
        TransportError::Rejected(ErrorCode::QuotaExceeded),
        TransportError::connect(ConnectFailure::ConnectionRefused),
    ] {
        let clock = start();
        let (alice, bob, node) = parties(&clock).await;
        let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
        keep_grant_of(&alice, &bob);
        chat.mesh.answer_puts([Err(failure)]);

        let (delivery, id) = chat.say("text 1").await;

        assert_eq!(delivery, Delivery::Queued);
        chat.clock.advance(LONGEST_WAIT);
        assert_eq!(counts(&chat.resend().await), (1, 0, 0));
        assert_eq!(chat.state(&id), DeliveryState::Sent);
        assert_eq!(chat.mesh.put_attempts(BOB_MAILBOX), 2);
        assert_eq!(chat.mesh.intro_attempts(), 0);
    }
}

#[tokio::test]
async fn a_grant_whose_address_this_device_may_not_dial_sends_the_text_by_the_intro_queue() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
    let node_that_is_not_typed = 4;
    keep_grant_at(&alice, &bob, node_that_is_not_typed, 1);
    chat.mesh.answer_puts([Err(TransportError::connect(
        ConnectFailure::DestinationRefused,
    ))]);

    for text in texts(1..=2) {
        assert_eq!(chat.say(&text).await.0, Delivery::Intro, "{text}");
    }

    assert_eq!(chat.mesh.put_attempts(BOB_MAILBOX), 1, "not dialled again");
    assert_eq!(read_by(&bob, &stored_intro_blobs(&chat.mesh)), texts(1..=2));
}

#[tokio::test]
async fn a_text_sealed_for_the_intro_queue_after_a_refusal_never_goes_back_to_the_mailbox() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let mut records = records_of(&mut alice);
    let mut chat = answered_chat(&alice, &mut records, &bob, node, &clock).await;
    keep_grant_of(&alice, &bob);
    // The mailbox refuses the text, and no node has a ticket for its new seal.
    chat.mesh.answer_puts([Err(DENIED)]);
    chat.mesh
        .answer_intros([no_ticket(), no_ticket(), no_ticket()]);
    let (delivery, id) = chat.say("text 2").await;
    assert_eq!(delivery, Delivery::Queued);
    let sealed = queued_rows(&alice);

    for _ in 0..2 {
        chat.clock.advance(LONGEST_WAIT);
        assert_eq!(counts(&chat.resend().await), (0, 1, 0));
    }

    assert!(queued_rows(&alice) == sealed, "nothing is sealed again");
    let head = alice
        .profile
        .queue_head(&address_of(&bob), &OwnMailboxes::unread(b"public"))
        .unwrap()
        .unwrap();
    assert!(matches!(head.route(), Route::Intro { .. }));
    chat.clock.advance(LONGEST_WAIT);
    assert_eq!(counts(&chat.resend().await), (1, 0, 0));
    assert_eq!(chat.state(&id), DeliveryState::Sent);
    assert_eq!(chat.mesh.all_put_attempts(), 1, "only the refused one");
    let mut inbox = bob.profile.inbox(super::clock());
    let (received, _) = inbox
        .read_from(
            &bob.account,
            stored_intro_blobs(&chat.mesh).last().unwrap(),
            BlobSource::IntroQueue,
        )
        .unwrap();
    assert_eq!(received.as_slice(), b"text 2");
}

/// Turns `chat` to `contact`, whose records the node serves from now on: one messenger that
/// writes to several contacts of Alice.
fn turn_to(chat: &mut Chat<'_>, contact: &Party, records: &OneNode) {
    std::mem::swap(
        &mut *chat.directory.lock().unwrap(),
        &mut *records.directory.lock().unwrap(),
    );
    chat.card = card_at(contact, 1);
    chat.account = SdkAccountId::from_crypto(contact.account_id());
}

/// Bob and Mallory are contacts of Alice, and Mallory grants the mailbox of Bob at `version`: he
/// holds a grant of Bob, so he knows its id, and the write key he sends is wrong. The node refuses
/// the acknowledgement that Alice puts there for Mallory.
async fn refuse_the_grant_of_mallory(
    chat: &mut Chat<'_>,
    mallory: &Party,
    records: &OneNode,
    version: u64,
) {
    turn_to(chat, mallory, records);
    assert_eq!(chat.say("to mallory").await.0, Delivery::Intro);
    keep_grant_at(chat.alice, mallory, 1, version);
    let acknowledgement = plant_mailbox_copy(chat.alice, mallory);
    let puts = chat.mesh.put_attempts(BOB_MAILBOX);
    chat.mesh.answer_puts([Err(DENIED)]);
    assert_eq!(counts(&chat.resend().await), (0, 0, 1));
    assert_eq!(chat.mesh.put_attempts(BOB_MAILBOX), puts + 1);
    assert_eq!(
        chat.alice
            .profile
            .queue_state(&address_of(mallory), &acknowledgement.id)
            .unwrap(),
        Some(CoreState::Failed(CoreFailure::Unreachable))
    );
}

/// Mallory, on the clock of the scene, and the node that serves his records.
async fn mallory_on(clock: &ManualClock) -> (Party, OneNode) {
    let environment = ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock());
    let mut mallory = party_in("mallory", 3, 1, &environment).await;
    let records = node_of(&mut mallory);
    (mallory, records)
}

#[tokio::test]
async fn a_refused_grant_of_one_contact_leaves_the_grant_of_another_for_the_same_mailbox_usable() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let (mallory, records) = mallory_on(&clock).await;
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
    assert_eq!(chat.say("text 1").await.0, Delivery::Intro);
    keep_grant_of(&alice, &bob);
    refuse_the_grant_of_mallory(&mut chat, &mallory, &records, 1).await;
    turn_to(&mut chat, &bob, &records);
    let acknowledgement = plant_mailbox_copy(&alice, &bob);

    let (delivery, _) = chat.say("text 2").await;

    let state = alice
        .profile
        .queue_state(&address_of(&bob), &acknowledgement.id)
        .unwrap();
    assert_eq!(
        (delivery, state, chat.mesh.put_attempts(BOB_MAILBOX)),
        (Delivery::Put, Some(CoreState::Sent), 3),
        "the acknowledgement and the text for Bob go to his mailbox"
    );
}

#[tokio::test]
async fn a_refused_grant_of_one_contact_does_not_replace_the_refusal_of_another() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let (mallory, records) = mallory_on(&clock).await;
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
    keep_grant_of(&alice, &bob);
    chat.mesh.answer_puts([Err(DENIED)]);
    assert_eq!(chat.say("text 1").await.0, Delivery::Intro);
    refuse_the_grant_of_mallory(&mut chat, &mallory, &records, 2).await;
    turn_to(&mut chat, &bob, &records);

    let (delivery, _) = chat.say("text 2").await;

    assert_eq!(
        (delivery, chat.mesh.put_attempts(BOB_MAILBOX)),
        (Delivery::Intro, 2),
        "the dead grant of Bob is not tried again"
    );
}

/// A text copy of Alice for Bob, bound to `route`, whose history row is not there.
fn plant_text_with_no_row(alice: &Party, bob: &Party, route: Route) -> CoreMessageId {
    let id = CoreMessageId::from_bytes([0xEE; 16]);
    let now = alice.profile.outbox_now().unwrap();
    let attempt = Attempt::First { history_index: 99 };
    let copy = QueuedCopy::new(id, now, route, attempt, SealedBlob::for_tests(&[1, 2, 3])).unwrap();
    let settings = alice.profile.outbox_settings();
    alice
        .profile
        .database
        .transaction(|transaction| {
            enqueue_in(
                transaction,
                &settings,
                &address_of(bob),
                &copy,
                Admission::Message,
            )
        })
        .unwrap();
    id
}

#[tokio::test]
async fn a_text_whose_history_row_is_gone_counts_as_dropped_on_both_routes() {
    let to_the_mailbox = || Route::Mailbox {
        network: b"public".to_vec(),
    };
    let to_the_intro_node = || Route::Intro {
        network: b"public".to_vec(),
        custodian: fixed_peer_id(1).to_bytes(),
    };
    for (route, puts) in [(to_the_mailbox(), 1), (to_the_intro_node(), 0)] {
        let clock = start();
        let (alice, bob, node) = parties(&clock).await;
        let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
        assert_eq!(chat.say("text 1").await.0, Delivery::Intro);
        keep_grant_of(&alice, &bob);
        chat.mesh.answer_puts([Err(DENIED)]);
        chat.mesh.answer_intros([no_ticket()]);
        let lost = plant_text_with_no_row(&alice, &bob, route);

        let report = chat.resend().await;

        assert_eq!((counts(&report), report.dropped()), ((0, 0, 0), 1));
        assert_eq!(
            alice.profile.copy_state(&lost).unwrap(),
            Some(CoreState::Dropped(DropReason::HistoryGone))
        );
        assert_eq!(chat.mesh.put_attempts(BOB_MAILBOX), puts);
    }
}
