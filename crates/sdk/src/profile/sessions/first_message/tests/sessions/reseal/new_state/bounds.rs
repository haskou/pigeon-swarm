// SPDX-License-Identifier: AGPL-3.0-only
//! What the new seals of one device cost, and what a new seal that fails leaves: one bundle and
//! one state for all the texts that one silent state holds, no seal without a bundle that
//! verifies, one failure for each pass, and the copies that are sealed already still go out.

use super::super::super::{
    accepted_not_sent::{fill_the_outbox, serving_records_of},
    identity_change::{marks_a_change_of, verifies},
    outbox_paths::{DENIED, set_before_directory},
    refused_ticket::{LONGEST_WAIT, card_of_two_intro_nodes, no_ticket, texts as numbered},
    send_conflict::OtherHandle,
};
use pigeon_store::correspondents::trust::plant_row_for_a_test as plant_trust;

use super::*;
use crate::profile::duration_ms;

/// The states that the copies of Alice for Bob's device name, in the order of their texts.
fn states(alice: &Party, bob: &Party) -> Vec<BaseKey> {
    alice
        .profile
        .due_copies(&address_of(bob), u64::MAX)
        .unwrap()
        .iter()
        .map(|copy| *copy.state().as_bytes())
        .collect()
}

/// Alice wrote seven texts to Bob, which a node took and nothing answered; they are due. Returns
/// their ids.
async fn seven_due(chat: &mut Chat<'_>) -> Vec<MessageId> {
    let mut ids = Vec::new();
    for text in numbered(1..=7) {
        let (delivery, id) = chat.say(&text).await;
        assert_eq!(delivery, Delivery::Intro);
        ids.push(id);
    }
    chat.clock.advance(WAIT);
    ids
}

#[tokio::test]
async fn seven_texts_of_one_silent_state_cost_one_bundle_and_one_state() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
    seven_due(&mut chat).await;
    let silent = current_state(&alice, &bob);
    assert_eq!(states(&alice, &bob), [silent; 7]);
    assert_eq!(fetches(&chat), 1);

    let report = chat.resend().await;

    assert_eq!(sent_counts(&report), (7, 0, 0));
    assert_eq!(fetches(&chat), 2, "one bundle for the seven");
    let fresh = current_state(&alice, &bob);
    assert!(fresh != silent, "a new state");
    assert_eq!(states(&alice, &bob), [fresh; 7]);

    // A text on the new state that is silent for another wait costs one state more.
    let (_, eighth) = chat.say("text 8").await;
    assert_eq!(fetches(&chat), 2, "a new text uses the current state");
    clock.advance(WAIT);

    let report = chat.resend().await;

    assert_eq!(sent_counts(&report), (1, 0, 7), "the seven had their turn");
    assert_eq!(fetches(&chat), 3);
    let third = current_state(&alice, &bob);
    assert!(third != silent && third != fresh);
    assert!(states(&alice, &bob) == [third], "the eighth names it");
    assert_eq!(chat.core(&eighth), CoreState::AwaitingAck(Round::Reseal));
}

#[tokio::test]
async fn the_second_intro_node_and_a_refused_put_cost_no_second_state() {
    for by_put in [false, true] {
        let clock = start();
        let (alice, bob, node) = parties(&clock).await;
        let card = card_of_two_intro_nodes(&bob);
        let mut chat = Chat::open(&alice, &bob, node, card, &one_node(), &clock).await;
        let (_, id) = chat.say("text 1").await;
        let silent = current_state(&alice, &bob);
        clock.advance(WAIT);
        if by_put {
            keep_grant_of(&alice, &bob);
            chat.mesh.answer_puts([Err(DENIED)]);
        }
        chat.mesh.answer_intros([no_ticket()]);
        let intros = chat.mesh.intro_attempts();

        let report = chat.resend().await;

        assert_eq!(sent_counts(&report), (1, 0, 0), "by a put: {by_put}");
        assert_eq!(chat.mesh.all_put_attempts(), usize::from(by_put));
        assert_eq!(
            chat.mesh.intro_attempts(),
            intros + 2,
            "the first intro node had no ticket"
        );
        assert_eq!(fetches(&chat), 2, "one state for the text: {by_put}");
        let fresh = current_state(&alice, &bob);
        assert!(fresh != silent, "a new state");
        assert_eq!(chat.core(&id), CoreState::AwaitingAck(Round::Reseal));
        assert!(states(&alice, &bob) == [fresh], "the text names it");
    }
}

/// A pass over the seven texts `ids` sealed nothing: `asked` bundles were fetched, every text
/// still waits for its first new seal and the session row is `row`, byte for byte.
async fn a_pass_that_seals_nothing(
    chat: &mut Chat<'_>,
    bob: &Party,
    ids: &[MessageId],
    row: &[u8],
    asked: usize,
) {
    let (before, sent) = (fetches(chat), taken(chat));

    let report = chat.resend().await;

    assert_eq!(fetches(chat), before + asked);
    assert_eq!(taken(chat), sent, "nothing was sent");
    assert_eq!(sent_counts(&report), (0, 0, 0));
    assert_eq!((report.to_send(), report.awaiting_ack()), (0, 7));
    for id in ids {
        assert_eq!(chat.core(id), CoreState::AwaitingAck(Round::First));
    }
    assert!(
        chat.alice.row_for(bob).unwrap() == row,
        "the row is as before"
    );
    chat.clock.advance(LONGEST_WAIT);
}

/// A pass over the seven texts seals them all on one state, and Bob reads each once, in order.
async fn a_pass_that_delivers(chat: &mut Chat<'_>, bob: &Party) {
    let (before, known) = (fetches(chat), taken(chat));

    let report = chat.resend().await;

    assert_eq!(sent_counts(&report), (7, 0, 0));
    assert_eq!(fetches(chat), before + 1);
    bob_reads(bob, &new_blobs(chat, known));
    assert_eq!(requested(bob, chat.alice), numbered(1..=7));
}

#[tokio::test]
async fn without_a_bundle_that_verifies_nothing_is_sealed_and_each_node_is_asked_once() {
    let carols = node_of(&mut party("carol", 3).await).directory;
    let carols = std::mem::take(&mut *carols.lock().unwrap());
    // A node with no bundle is passed over for the next one; a bundle that does not verify, here
    // the one of Carol, ends the route.
    for (served, asked) in [(MemoryDirectory::default(), 2), (carols, 1)] {
        let clock = start();
        let (alice, bob, node) = parties(&clock).await;
        let card = card_of_two_intro_nodes(&bob);
        let mut chat = Chat::open(&alice, &bob, node, card, &one_node(), &clock).await;
        let ids = seven_due(&mut chat).await;
        let row = alice.row_for(&bob).unwrap();
        let served = serving_records_of(&bob, served).await;
        let good = std::mem::replace(&mut *chat.directory.lock().unwrap(), served);

        for _ in 0..2 {
            a_pass_that_seals_nothing(&mut chat, &bob, &ids, &row, asked).await;
        }

        *chat.directory.lock().unwrap() = good;
        a_pass_that_delivers(&mut chat, &bob).await;
    }
}

#[tokio::test]
async fn a_commit_that_is_refused_ends_the_new_seals_of_the_pass() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
    let ids = seven_due(&mut chat).await;
    let row = alice.row_for(&bob).unwrap();
    // The trust record of Bob, verified, and the one with a change of his identity.
    let account = bob.account_id();
    let trust = format!("trust.v1.{}", hex_of(account.as_bytes()));
    let stored = |name: &str| alice.profile.database.get(name).unwrap().unwrap().to_vec();
    verifies(&alice, &bob);
    let verified = stored(&trust);
    marks_a_change_of(&alice.profile, &bob);
    let changed = stored(&trust);
    let restore =
        |alice: &Party| plant_trust(&alice.profile.database, &account, &verified).unwrap();
    restore(&alice);
    // Another handle stores the change between each seal and its commit, which refuses the commit,
    // and the user reconfirms Bob before a node is asked again.
    let other = std::rc::Rc::new(OtherHandle::of(&alice, &bob));
    let reconfirming = set_before_directory({
        let other = std::rc::Rc::clone(&other);
        let verified = verified.clone();
        move || plant_trust(&other.profile.database, &account, &verified).unwrap()
    });
    let marking = test_hook::set(move || {
        plant_trust(&other.profile.database, &account, &changed).unwrap();
    });

    for _ in 0..2 {
        a_pass_that_seals_nothing(&mut chat, &bob, &ids, &row, 1).await;
        restore(&alice);
    }

    drop((marking, reconfirming));
    a_pass_that_delivers(&mut chat, &bob).await;
}

#[tokio::test]
async fn a_new_seal_with_no_room_in_the_bytes_of_the_outbox_ends_its_own_text_and_the_device_waits()
{
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
    let ids = seven_due(&mut chat).await;
    let row = alice.row_for(&bob).unwrap();
    fill_the_outbox(&alice).await;
    let bundles = fetches(&chat);

    let report = chat.resend().await;

    assert_eq!(fetches(&chat), bundles + 1);
    assert_eq!(sent_counts(&report), (0, 0, 1));
    assert_eq!(report.awaiting_ack(), 6);
    assert_eq!(chat.core(&ids[0]), failed(FailureReason::Unanswered));
    for id in &ids[1..] {
        assert_eq!(chat.core(id), CoreState::AwaitingAck(Round::First));
    }
    assert!(alice.row_for(&bob).unwrap() == row, "the row is as before");

    let at_once = chat.resend().await;

    assert_eq!(fetches(&chat), bundles + 1, "the device waits");
    assert_eq!(sent_counts(&at_once), (0, 0, 0));
    assert_eq!(at_once.awaiting_ack(), 6);
    clock.advance(LONGEST_WAIT);

    let after_the_wait = chat.resend().await;

    assert_eq!(fetches(&chat), bundles + 2, "one bundle for each wait");
    assert_eq!(sent_counts(&after_the_wait), (0, 0, 1));
}

#[tokio::test]
async fn a_new_seal_that_fails_holds_no_sealed_copy_back_and_its_wait_grows() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let mut records = records_of(&mut alice);
    let mut chat = answered(&alice, &mut records, &bob, node, &clock).await;
    // The acknowledgement of Bob's reply goes out, so nothing but the text waits.
    chat.resend().await;
    clock.advance(LONGEST_WAIT);
    chat.resend().await;
    clock.advance(WAIT);
    let served = serving_records_of(&bob, MemoryDirectory::default()).await;
    *chat.directory.lock().unwrap() = served;
    let settings = alice.profile.outbox_settings();

    for failures in 0..3 {
        chat.mesh.answer_puts([Err(TransportError::TimedOut)]);
        let (delivery, queued) = chat.say("sealed before the pass").await;
        assert_eq!(delivery, Delivery::Queued);
        let (puts, asked) = (chat.mesh.stored_in(BOB_MAILBOX).len(), fetches(&chat));

        let report = chat.resend().await;

        assert_eq!(fetches(&chat), asked + 1, "the new seal found no bundle");
        assert_eq!(sent_counts(&report), (1, 0, 0), "pass {failures}");
        assert_eq!(chat.state(&queued), DeliveryState::Sent);
        assert_eq!(chat.mesh.stored_in(BOB_MAILBOX).len(), puts + 1);
        let next = report.next_attempt().expect("the text waits");
        let wait = next
            .duration_since(clock.wall_clock().now())
            .expect("the wait of the failed seal stands");
        let (shortest, longest) = (
            settings.next_attempt(failures, |_| 0),
            settings.next_attempt(failures, |bound| bound - 1),
        );
        assert!(
            (duration_ms(shortest)..=duration_ms(longest)).contains(&duration_ms(wait)),
            "{failures} failures before: {wait:?} is not in {shortest:?}..={longest:?}"
        );
        clock.advance(wait);
    }
}
