// SPDX-License-Identifier: AGPL-3.0-only
//! The session state of a new seal (ADR 0021 section 2.6.2, "Re-seal"): a text that nothing
//! answered is sealed again on a state that Alice starts from a fetched bundle, because Bob may
//! have deleted the state of the first seal with her contact or her message request. Both are real
//! profiles with real libsignal sessions; Bob opens the blobs that the node of the mesh double
//! took.

use pigeon_proto::payload_envelope::MAX_TEXT_BYTES;

use super::super::{
    delivery_ack::queue_ack,
    grants::with_mailbox,
    outbox::address_of,
    refused_ticket::{BOB_MAILBOX, Chat, counts as sent_counts, one_node, stored_intro_blobs},
    seen_messages::{holds_grant_of, open_in, texts},
};
use super::{
    sealed_state::{BaseKey, current_state},
    *,
};

mod bounds;
mod due_early;
mod receiver;
mod silence;

/// The texts of the message request of Alice that Bob holds, oldest first; none without a request.
fn requested(bob: &Party, alice: &Party) -> Vec<String> {
    let account = SdkAccountId::from_crypto(alice.account_id());
    bob.profile
        .message_request_texts(&account)
        .map(|request| {
            request
                .texts()
                .iter()
                .map(|kept| String::from_utf8(kept.text().to_vec()).unwrap())
                .collect()
        })
        .unwrap_or_default()
}

/// Bob reads `blobs` one after the other; one that he cannot open is lost.
fn bob_reads(bob: &Party, blobs: &[Vec<u8>]) {
    for blob in blobs {
        let _ = open(bob, blob);
    }
}

/// The blobs that the node took after the first `known` of them: the intros, then the `Put`s.
fn new_blobs(chat: &Chat<'_>, known: (usize, usize)) -> Vec<Vec<u8>> {
    let mut blobs = stored_intro_blobs(&chat.mesh).split_off(known.0);
    blobs.extend(chat.mesh.stored_in(BOB_MAILBOX).split_off(known.1));
    blobs
}

/// How many intros and how many `Put`s the node took so far.
fn taken(chat: &Chat<'_>) -> (usize, usize) {
    (
        chat.mesh.stored_intros().len(),
        chat.mesh.stored_in(BOB_MAILBOX).len(),
    )
}

/// Alice wrote "text 1", Bob accepted her and answered, and she holds his grant: the session is
/// answered and her next texts go by `Put`.
async fn answered<'a>(
    alice: &'a Party,
    records: &mut DirectoryClient<MemoryDirectory>,
    bob: &Party,
    node: OneNode,
    clock: &ManualClock,
) -> Chat<'a> {
    let chat = super::super::refused_ticket::answered_chat(alice, records, bob, node, clock).await;
    bob.profile.accept_request_for_a_test(&alice.account_id());
    keep_grant_of(alice, bob);
    chat
}

#[tokio::test]
async fn a_text_to_a_person_who_deleted_the_request_is_in_a_new_request_after_the_wait() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
    chat.say("text 1").await;
    bob_reads(&bob, &new_blobs(&chat, (0, 0)));
    assert_eq!(requested(&bob, &alice), ["text 1"]);
    bob.profile
        .delete_message_request(&alice.account_id())
        .unwrap();
    chat.say("text 2").await;
    bob_reads(&bob, &new_blobs(&chat, (1, 0)));
    assert_eq!(requested(&bob, &alice), [""; 0], "the text is lost so far");
    let known = taken(&chat);
    clock.advance(WAIT);

    let report = chat.resend().await;

    assert_eq!(sent_counts(&report), (2, 0, 0));
    bob_reads(&bob, &new_blobs(&chat, known));
    assert_eq!(requested(&bob, &alice), ["text 2"]);
}

#[tokio::test]
async fn a_text_to_a_person_who_deleted_the_contact_is_in_a_new_request_after_the_wait() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let mut records = records_of(&mut alice);
    let mut chat = answered(&alice, &mut records, &bob, node, &clock).await;
    bob.profile.delete_contact(&alice.account_id()).unwrap();
    assert_eq!(chat.say("text 2").await.0, Delivery::Put);
    bob_reads(&bob, &new_blobs(&chat, (1, 0)));
    assert_eq!(requested(&bob, &alice), [""; 0], "the text is lost so far");
    let known = taken(&chat);
    clock.advance(WAIT);

    chat.resend().await;

    bob_reads(&bob, &new_blobs(&chat, known));
    assert_eq!(requested(&bob, &alice), ["text 2"]);
}

#[tokio::test]
async fn a_text_to_a_contact_who_was_added_again_and_is_silent_is_in_the_chat_and_acknowledged() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    with_mailbox(&bob, b"public");
    let mut records = records_of(&mut alice);
    let mut chat = answered(&alice, &mut records, &bob, node, &clock).await;
    bob.profile.delete_contact(&alice.account_id()).unwrap();
    // Bob adds her: her list is fetched, and nothing is sent.
    let added = learn(&bob, &alice, &alice.device_list).unwrap();
    bob.profile.note_lists_fetched_for_a_test(&added);
    bob.profile.accept_request_for_a_test(&alice.account_id());
    holds_grant_of(&bob, &alice);
    let (delivery, id) = chat.say("text 2").await;
    assert_eq!(delivery, Delivery::Put);
    bob_reads(&bob, &new_blobs(&chat, (1, 0)));
    assert_eq!(texts(&bob, &alice), [b""; 0], "the text is lost so far");
    let known = taken(&chat);
    clock.advance(WAIT);

    chat.resend().await;

    let mut inbox = bob
        .profile
        .inbox(Arc::new(clock.wall_clock()))
        .reading(&bob.profile.use_for_tests(b"public"));
    for blob in new_blobs(&chat, known) {
        if let Ok((_, replies)) = open_in(&bob, &mut inbox, &blob)
            && let Some(due) = replies.ack
        {
            queue_ack(&bob, &mut records, due).await.unwrap();
        }
    }
    assert_eq!(texts(&bob, &alice), [b"text 2"]);
    chat.post.hold(vec![queued_blob(&bob, &alice)]);
    while chat.inbox.poll().await.unwrap().is_some() {}
    assert_eq!(chat.state(&id), DeliveryState::Acknowledged);
}

/// The first copy that `owner` holds queued for the device of `peer`.
fn queued_blob(owner: &Party, peer: &Party) -> Vec<u8> {
    owner
        .profile
        .queue_head(&address_of(peer), &OwnMailboxes::unread(b"public"))
        .unwrap()
        .expect("a queued copy")
        .blob()
        .to_vec()
}

/// Gives the copies that await their acknowledgement the ids of each other, so that their row
/// names, which hold the ids, sort in the reverse of the order they were written in.
fn reverse_the_names(alice: &Party) {
    /// Where the id stands in the value of a row: behind the format byte.
    const ID: std::ops::Range<usize> = 1..17;
    /// Where the index of the history row stands: behind the id, two bytes and two times.
    const INDEX: std::ops::Range<usize> = 35..43;
    let database = &alice.profile.database;
    let mut names = database.names_with_prefix("outbox.s.v1.").unwrap();
    names.sort();
    let mut rows: Vec<Vec<u8>> = names
        .iter()
        .map(|name| database.get(name).unwrap().unwrap().to_vec())
        .collect();
    let ids: Vec<Vec<u8>> = rows.iter().map(|row| row[ID].to_vec()).collect();
    rows.sort_by(|one, other| other[INDEX].cmp(&one[INDEX]));
    for ((name, id), mut row) in names.iter().zip(ids).zip(rows) {
        row[ID].copy_from_slice(&id);
        alice.plant_row_at(name, &row);
    }
}

#[tokio::test]
async fn texts_that_are_sealed_again_in_one_pass_arrive_in_the_order_they_were_written() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
    let written = super::super::refused_ticket::texts(1..=8);
    for text in &written {
        chat.say(text).await;
    }
    reverse_the_names(&alice);
    clock.advance(WAIT);

    let report = chat.resend().await;

    assert_eq!(sent_counts(&report), (8, 0, 0));
    bob_reads(&bob, &new_blobs(&chat, (8, 0)));
    assert_eq!(requested(&bob, &alice), written);
}

/// How many bundles the directory of `chat` was asked for so far.
fn fetches(chat: &Chat<'_>) -> usize {
    chat.directory
        .lock()
        .unwrap()
        .requests
        .iter()
        .filter(|request| matches!(request, DirectoryRequest::FetchBundle { .. }))
        .count()
}

#[tokio::test]
async fn a_text_of_the_limit_to_a_deleted_contact_is_whole_in_the_new_request_with_the_grant() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let mut records = records_of(&mut alice);
    let mut chat = answered(&alice, &mut records, &bob, node, &clock).await;
    bob.profile.delete_contact(&alice.account_id()).unwrap();
    let longest: String = ('a'..='z').cycle().take(MAX_TEXT_BYTES).collect();
    assert_eq!(chat.say(&longest).await.0, Delivery::Put);
    bob_reads(&bob, &new_blobs(&chat, (1, 0)));
    let (known, bundles) = (taken(&chat), fetches(&chat));
    clock.advance(WAIT);

    chat.resend().await;

    assert_eq!(fetches(&chat), bundles + 1);
    let sealed = new_blobs(&chat, known);
    // The text is the newest: "text 1" goes before it.
    let newest = sealed.last().unwrap();
    let mut opened =
        bob.profile
            .open_first_message_on_a_copy(&bob.account, newest, &super::super::clock());
    let grant = opened
        .take_write_grant()
        .expect("the grant of Alice goes with it");
    assert_eq!(grant.network_id(), &public());
    bob_reads(&bob, &sealed);
    assert!(requested(&bob, &alice) == [longest], "byte for byte");
}
