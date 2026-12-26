// SPDX-License-Identifier: AGPL-3.0-only
//! Which events make a waiting text due before its wait has passed (ADR 0021 section 2.6.2,
//! "Re-seal"), and what still holds such a text back: the own mailboxes that were not read to
//! empty since, and a queue with no room, which leaves it waiting.

use super::super::super::{
    accepted_not_sent::fill_the_outbox,
    base_key_lists::is_refused_as_a_replay,
    pending_scene::{both_devices_list, two_devices},
    refused_ticket::LONGEST_WAIT,
};
use super::super::{
    queued_again::{QUEUED_AGAIN, SECOND},
    sealed_state::start_of_bob,
};
use super::*;

/// When a node took each text of `alice` for the device of `bob` that waits for its
/// acknowledgement, and when it is due, in the order the texts were written.
fn waits(alice: &Party, bob: &Party) -> Vec<(u64, u64)> {
    alice
        .profile
        .due_copies(&address_of(bob), u64::MAX)
        .unwrap()
        .iter()
        .map(|copy| (copy.wait().sent_at, copy.wait().due_at))
        .collect()
}

/// The own full wait of a text that a node took at `sent_at`.
const fn own_wait(sent_at: u64) -> (u64, u64) {
    (sent_at, sent_at + WAIT.as_secs())
}

/// Alice reads `blob` from her own mailbox and nothing is left in it.
async fn alice_reads(chat: &mut Chat<'_>, blob: Vec<u8>) {
    chat.post.hold(vec![blob]);
    while chat.inbox.poll().await.unwrap().is_some() {}
    chat.post.hold(Vec::new());
}

#[tokio::test]
async fn a_state_that_the_device_of_the_contact_starts_makes_every_text_for_it_due_now() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let mut records = records_of(&mut alice);
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
    chat.say("text 1").await;
    let first = alice.profile.outbox_now().unwrap();
    clock.advance(Duration::from_hours(1));
    chat.say("text 2").await;
    let second = alice.profile.outbox_now().unwrap();
    assert_eq!(waits(&alice, &bob), [own_wait(first), own_wait(second)]);
    clock.advance(SECOND);
    let started = start_of_bob(&alice, &bob, &mut records).await;

    alice_reads(&mut chat, started).await;

    let now = alice.profile.outbox_now().unwrap();
    assert_eq!(
        waits(&alice, &bob),
        [(first, now), (second, now)],
        "the time a node took the text stays"
    );
}

#[tokio::test]
async fn a_replay_a_known_state_and_a_refused_first_message_make_no_text_due() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let mut records = records_of(&mut alice);
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
    chat.say("text 1").await;
    let started = start_of_bob(&alice, &bob, &mut records).await;
    clock.advance(Duration::from_hours(1));
    open(&alice, &started).unwrap();
    clock.advance(Duration::from_hours(1));
    chat.say("text 2").await;
    let taken_at = alice.profile.outbox_now().unwrap();
    clock.advance(Duration::from_hours(1));
    let before = waits(&alice, &bob);
    assert_eq!(before[1..], [own_wait(taken_at)]);

    let replayed = open(&alice, &started);

    assert!(is_refused_as_a_replay(&replayed), "{replayed:?}");
    assert_eq!(waits(&alice, &bob), before, "a replayed first message");
    let same_state = start_of_bob(&alice, &bob, &mut records).await;
    open(&alice, &same_state).unwrap();
    assert_eq!(waits(&alice, &bob), before, "a second one on the state");

    // Bob lost his session, so his next message starts a state once more: the list of the states
    // seen from his account is full, and the message is refused.
    let cap = lower_base_key_cap(1);
    delete_session_of(&bob, &alice);
    let refused = open(&alice, &start_of_bob(&alice, &bob, &mut records).await);
    assert!(
        matches!(refused, Err(ReceiveError::BaseKeysFull)),
        "{refused:?}"
    );
    assert_eq!(waits(&alice, &bob), before, "a refused first message");

    // The control: such a message makes the text due once the list has room.
    drop(cap);
    delete_session_of(&bob, &alice);
    open(&alice, &start_of_bob(&alice, &bob, &mut records).await).unwrap();
    let now = alice.profile.outbox_now().unwrap();
    assert_eq!(waits(&alice, &bob), [before[0], (taken_at, now)]);
}

/// Deletes the session that `owner` holds with the device of `peer`.
fn delete_session_of(owner: &Party, peer: &Party) {
    let row = row_name(&address_of(peer));
    owner.profile.database.delete(&row).unwrap();
    assert!(owner.row_for(peer).is_none());
}

#[tokio::test]
async fn an_ordinary_message_of_an_answered_session_makes_no_text_due() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let mut records = records_of(&mut alice);
    let mut chat = answered(&alice, &mut records, &bob, node, &clock).await;
    chat.say("text 2").await;
    let before = waits(&alice, &bob);
    bob_reads(&bob, &new_blobs(&chat, (0, 0)));
    clock.advance(Duration::from_hours(1));

    let ordinary = start_of_bob(&alice, &bob, &mut records).await;
    open(&alice, &ordinary).unwrap();

    assert_eq!(waits(&alice, &bob), before);
}

#[tokio::test]
async fn a_state_that_another_device_of_the_account_starts_makes_no_text_due() {
    let clock = start();
    let (mut alice, bob, second, node, _second_directory) = two_devices(&clock).await;
    let mut records = records_of(&mut alice);
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
    let text = chat
        .messenger
        .send(&mut chat.inbox, &chat.card, &chat.network, b"text 1")
        .await
        .unwrap();
    assert!(
        text.devices()
            .iter()
            .any(|(_, delivery)| *delivery == Delivery::Intro),
        "{text:?}"
    );
    let taken_at = alice.profile.outbox_now().unwrap();
    assert_eq!(waits(&alice, &bob), [own_wait(taken_at)]);
    clock.advance(Duration::from_hours(1));

    // The second device sends the records of the account that name both, as a linked device does.
    second.profile.database.delete("own.records.v1").unwrap();
    let both = both_devices_list(&bob, &second, FIRST_VERSION + 2);
    second
        .profile
        .keep_published_records(&bob.account_id(), &bob.identity_doc, &both)
        .unwrap();
    let of_second = start_of_bob(&alice, &second, &mut records).await;
    open(&alice, &of_second).unwrap();

    assert!(alice.row_for(&second).is_some(), "the state was stored");
    assert_eq!(waits(&alice, &bob), [own_wait(taken_at)]);
    let of_first = start_of_bob(&alice, &bob, &mut records).await;
    alice_reads(&mut chat, of_first).await;
    let now = alice.profile.outbox_now().unwrap();
    assert_eq!(waits(&alice, &bob), [(taken_at, now)], "the control");
}

#[tokio::test]
async fn a_text_that_no_node_had_taken_keeps_its_own_full_wait() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let mut records = records_of(&mut alice);
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
    chat.mesh.answer_intros([refusal()]);
    assert_eq!(chat.say("text 1").await.0, Delivery::Queued);
    clock.advance(LONGEST_WAIT);
    let started = start_of_bob(&alice, &bob, &mut records).await;
    alice_reads(&mut chat, started).await;

    assert_eq!(sent_counts(&chat.resend().await), (1, 0, 0));

    let taken_at = alice.profile.outbox_now().unwrap();
    assert_eq!(waits(&alice, &bob), [own_wait(taken_at)]);
}

#[tokio::test]
async fn a_silent_text_brings_only_the_texts_that_were_sealed_on_its_state() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
    let mut taken_at = Vec::new();
    for text in ["silent", "same state", "other state"] {
        chat.say(text).await;
        taken_at.push(alice.profile.outbox_now().unwrap());
        clock.advance(Duration::from_hours(1));
    }
    names_another_state(&alice, 2);
    clock.advance(WAIT.checked_sub(Duration::from_hours(3)).unwrap());

    chat.resend().await;

    let now = alice.profile.outbox_now().unwrap();
    assert_eq!(
        waits(&alice, &bob),
        [
            (now, taken_at[0] + 2 * WAIT.as_secs()),
            (taken_at[1], now),
            own_wait(taken_at[2]),
        ]
    );
}

/// The waiting text of `alice` with history row `index` names the base point of the curve as the
/// state it was sealed on.
fn names_another_state(alice: &Party, index: u64) {
    let database = &alice.profile.database;
    let other = SealedBlob::for_tests(&[]).state;
    let mut changed = 0;
    for name in database.names_with_prefix("outbox.s.v1.").unwrap() {
        let mut row = database.get(&name).unwrap().unwrap().to_vec();
        if row[35..43] == index.to_be_bytes() {
            row[43..76].copy_from_slice(other.as_bytes());
            alice.plant_row_at(&name, &row);
            changed += 1;
        }
    }
    assert_eq!(changed, 1);
}

/// Alice wrote "to bob", a node took it, and then Bob's device started a state: the text is due.
async fn due_early<'a>(
    alice: &'a mut Party,
    bob: &Party,
    node: OneNode,
    clock: &ManualClock,
) -> Scene<'a> {
    let mut records = records_of(alice);
    let mut run = Scene::taken(alice, bob, node, clock.clone()).await;
    run.pass(Duration::from_hours(1));
    run.post
        .hold(vec![start_of_bob(run.alice, bob, &mut records).await]);
    run.read_to_empty().await;
    run.post.hold(Vec::new());
    run
}

#[tokio::test]
async fn a_text_that_is_due_early_waits_for_the_mailbox_of_every_network() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let mut run = due_early(&mut alice, &bob, node, &clock).await;
    let second = SdkNetworkId::from_proto(network(b"second"));
    let mut second_inbox = run
        .messenger
        .publish_inbox(&second, &roles())
        .await
        .unwrap();

    let unread = run.resend().await;

    assert_eq!((unread.sent(), unread.waiting_for_inbox()), (0, 1));
    assert_eq!(run.core(), AWAITING_FIRST);
    assert!(second_inbox.poll().await.unwrap().is_none());
    let read = run.resend().await;
    assert_eq!((read.sent(), read.waiting_for_inbox()), (1, 0));
    assert_eq!(run.core(), AWAITING_RESEALED);
}

#[tokio::test]
async fn an_early_new_seal_that_a_node_refused_goes_out_at_the_next_try_with_two_networks() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let mut run = due_early(&mut alice, &bob, node, &clock).await;
    let second = SdkNetworkId::from_proto(network(b"second"));
    let mut second_inbox = run
        .messenger
        .publish_inbox(&second, &roles())
        .await
        .unwrap();
    assert!(second_inbox.poll().await.unwrap().is_none());
    run.mesh.answer_intros([refusal(), refusal()]);
    assert_eq!(counts(&run.resend().await), (0, 1, 0, 0));
    assert_eq!(run.core(), QUEUED_AGAIN);
    run.pass(LONGEST_WAIT + SECOND);
    assert_eq!(run.resend().await.waiting_for_inbox(), 1, "an old read");
    assert!(second_inbox.poll().await.unwrap().is_none());

    let report = run.resend().await;

    assert_eq!((report.sent(), report.waiting_for_inbox()), (1, 0));
    assert_eq!(run.core(), AWAITING_RESEALED);
}

#[tokio::test]
async fn a_text_that_is_due_early_stays_waiting_when_the_device_has_no_room() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let mut records = records_of(&mut alice);
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    for number in 0..19 {
        let text = format!("text {number}");
        run.messenger
            .send(&mut run.inbox, &run.card, &run.network, text.as_bytes())
            .await
            .unwrap();
    }
    run.post
        .hold(vec![start_of_bob(&alice, &bob, &mut records).await]);
    run.read_to_empty().await;
    alice.profile.set_outbox_settings(smallest_device_cap());
    run.mesh
        .answer_intros((0..17).map(|_| refusal()).collect::<Vec<_>>());

    let full = run.resend().await;

    assert_eq!((full.sent(), full.failed()), (0, 0), "{full:?}");
    assert_eq!((full.to_send(), full.awaiting_ack()), (16, 4));
    let mut sent = 0;
    for _ in 0..32 {
        run.pass(LONGEST_WAIT);
        let report = run.resend().await;
        assert_eq!(report.failed(), 0, "{report:?}");
        sent += report.sent();
    }
    assert_eq!((sent, run.intros()), (20, 40), "each once more");
}

#[tokio::test]
async fn a_text_that_is_due_early_stays_waiting_when_the_commit_finds_the_outbox_full() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let mut run = due_early(&mut alice, &bob, node, &clock).await;
    let settings = run.alice.profile.outbox_settings();
    fill_the_outbox(run.alice).await;

    let full = run.resend().await;

    assert_eq!(counts(&full), (0, 0, 0, 0));
    assert_eq!(run.core(), AWAITING_FIRST);
    run.alice.profile.set_outbox_settings(settings);
    run.pass(LONGEST_WAIT);
    assert_eq!(run.resend().await.sent(), 1);
    assert_eq!(run.core(), AWAITING_RESEALED);
}
