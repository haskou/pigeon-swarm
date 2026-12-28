// SPDX-License-Identifier: AGPL-3.0-only
//! A first message that carries no text (a write grant alone) and comes from an account that the
//! user did not accept and that has no open request (ADR 0021 section 2.7): it is refused for good
//! and nothing of it is stored, so nobody gets an empty request, a deleted one does not come back
//! and no other request is evicted for it. The device of a contact sends such a message by itself,
//! and its user cannot know that the other person deleted them. Real `SQLCipher` files, real
//! libsignal sessions, real grants; the only double is the directory connection.

use super::grants::{grant_only, may_grant};
use super::request_delete::holds_request_of;
use super::*;

/// The sizes of the published batch of Bob: with none his bundle gives the last-resort prekey
/// alone, with three a first message spends a one-time prekey.
const BATCHES: [usize; 2] = [0, 3];

/// What Bob did with the account of Alice before her message with no text.
#[derive(Clone, Copy, Debug)]
enum Before {
    NeverSeen,
    RequestDeleted,
    ContactDeleted,
}

/// Alice, Bob and the first message with no text of Alice, on a session that Bob does not know.
async fn wrote_with_no_text(before: Before, one_time_prekeys: usize) -> (Party, Party, Vec<u8>) {
    let alice = party("alice", 0).await;
    let mut bob = party("bob", one_time_prekeys).await;
    if !matches!(before, Before::NeverSeen) {
        let text = send(&alice, &mut bob, b"may I write to you?")
            .await
            .unwrap();
        open(&bob, &text).unwrap();
        // Alice lost her session with Bob, so her next message starts a new one.
        alice.profile.delete_contact(&bob.account_id()).unwrap();
    }
    match before {
        Before::NeverSeen => {}
        Before::RequestDeleted => {
            bob.profile
                .delete_message_request(&alice.account_id())
                .unwrap();
        }
        Before::ContactDeleted => {
            bob.profile.accept_request_for_a_test(&alice.account_id());
            bob.profile.delete_contact(&alice.account_id()).unwrap();
        }
    }
    let message = with_no_text(&alice, &mut bob).await;
    (alice, bob, message)
}

/// The first message of `from` to `to`, which carries the grant of its mailbox and no text.
async fn with_no_text(from: &Party, to: &mut Party) -> Vec<u8> {
    may_grant(from, to);
    let message = grant_only(from, to).await.unwrap();
    assert!(starts_session(&message));
    message
}

fn is_refused(opened: &Result<Read, ReceiveError>) -> bool {
    matches!(opened, Err(ReceiveError::RequestWithoutText))
}

#[tokio::test]
async fn a_first_message_with_no_text_builds_no_request_and_stores_nothing() {
    let mut not_refused = Vec::new();
    for before in [
        Before::NeverSeen,
        Before::RequestDeleted,
        Before::ContactDeleted,
    ] {
        for batch in BATCHES {
            let (_alice, bob, message) = wrote_with_no_text(before, batch).await;
            let rows = every_row_of(&bob);

            let opened = open(&bob, &message);

            if !is_refused(&opened) || every_row_of(&bob) != rows {
                not_refused.push((before, batch, opened));
            }
        }
    }
    assert!(not_refused.is_empty(), "{not_refused:?}");
}

#[tokio::test]
async fn a_message_with_no_text_evicts_no_request_at_the_cap() {
    let _cap = lower_request_cap(1);
    let (alice, carol) = (party("alice", 0).await, party("carol", 0).await);
    let mut bob = party("bob", 0).await;
    let text = send(&carol, &mut bob, b"a real text").await.unwrap();
    open(&bob, &text).unwrap();
    let message = with_no_text(&alice, &mut bob).await;
    let rows = every_row_of(&bob);

    let refused = open(&bob, &message);

    assert!(is_refused(&refused), "{refused:?}");
    assert_eq!(every_row_of(&bob), rows, "the request of carol is whole");
    // The control: the cap is full, so a message of alice with a text does evict carol.
    let text = send(&alice, &mut bob, b"and a text").await.unwrap();
    open(&bob, &text).unwrap();
    assert!(holds_request_of(&bob, &alice) && !holds_request_of(&bob, &carol));
}

#[tokio::test]
async fn a_text_after_a_refused_message_with_no_text_opens_and_builds_the_request() {
    for batch in BATCHES {
        let (alice, mut bob, message) = wrote_with_no_text(Before::NeverSeen, batch).await;
        let text = send(&alice, &mut bob, b"now with a text").await.unwrap();
        assert!(starts_session(&text), "bob did not answer yet");
        let mut inbox = bob.profile.inbox(clock());
        let refused = inbox.read(&bob.account, &message);
        assert!(is_refused(&refused), "{batch}: {refused:?}");
        let held = bob.profile.held_one_time_prekey_ids().unwrap().len();
        assert_eq!(held, batch, "the refused message spent no prekey");

        let opened = inbox.read(&bob.account, &text);

        assert_eq!(opened.unwrap().as_slice(), b"now with a text", "{batch}");
        assert!(holds_request_of(&bob, &alice), "{batch}");
        let held = bob.profile.held_one_time_prekey_ids().unwrap().len();
        assert_eq!(held, batch.saturating_sub(1), "the text spent its prekey");
    }
}

#[tokio::test]
async fn a_message_with_no_text_of_an_open_request_is_taken_and_keeps_the_request() {
    let alice = party("alice", 0).await;
    let mut bob = party("bob", 0).await;
    let text = send(&alice, &mut bob, b"may I write to you?")
        .await
        .unwrap();
    open(&bob, &text).unwrap();
    let message = with_no_text(&alice, &mut bob).await;

    let opened = open(&bob, &message);

    assert!(matches!(*opened.unwrap(), Received::Control));
    assert!(holds_request_of(&bob, &alice));
}
