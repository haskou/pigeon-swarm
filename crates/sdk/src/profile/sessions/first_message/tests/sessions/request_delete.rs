// SPDX-License-Identifier: AGPL-3.0-only
//! What a delete of a message request leaves for the account that wrote it (ADR 0021 sections
//! 2.6.2 and 2.7): the acknowledgements owed for its texts are settled, so a later acceptance
//! acknowledges no deleted text; a message of the session the delete removed finds no contact; a
//! new seal of a text this device showed gets the one re-acknowledgement of an accepted account
//! and shows nothing. A first message with no text builds no request again
//! (`request_without_text.rs`). Real `SQLCipher` files, real libsignal sessions; the only double
//! is the directory connection.

use super::contact_deletion::{answer_key_of, fetched_and_answered};
use super::request_ack::{bob_read_a_request, settle};
use super::revoked_support::learn;
use super::seen_messages::{
    entry, established, holds_grant_of, id, open_in, queue_ack, queued_for, send_id, texts,
};
use super::*;
use crate::{closing::Closing, profile::contact_deletion::fault_hook};
use pigeon_store::{
    message_requests::{DeleteAllError, REQUEST_PAGE_ROWS},
    seen_messages::Seen,
};
use tokio::sync::watch;

/// Bob read the texts 7 and 8 of Alice's request; the user deletes it (or not), then adds Alice
/// again, which restores her contact and her grant. Returns how many acknowledgements the settle
/// queued.
async fn queued_after_adding_again(delete: bool) -> usize {
    let (mut alice, bob) = bob_read_a_request(&[7, 8]).await;
    if delete {
        bob.profile
            .delete_message_request(&alice.account_id())
            .unwrap();
        for number in [1, 7, 8] {
            assert!(
                matches!(entry(&bob, &alice, &id(number)), Some(Seen::Shown { .. })),
                "{number} is no longer owed"
            );
        }
    }
    super::revoked_support::learn(&bob, &alice, &alice.device_list).unwrap();
    bob.profile.accept_request_for_a_test(&alice.account_id());
    holds_grant_of(&bob, &alice);
    let queued = settle(&bob, &mut alice, None).await;
    assert_eq!(queued_for(&bob, &alice), usize::from(queued > 0));
    queued
}

#[tokio::test]
async fn adding_the_sender_again_after_a_delete_acknowledges_no_deleted_text() {
    assert_eq!(
        queued_after_adding_again(false).await,
        3,
        "control: without the delete, the first text and the two texts of the request are owed"
    );

    assert_eq!(queued_after_adding_again(true).await, 0);
}

#[tokio::test]
async fn a_message_of_the_session_the_delete_removed_cannot_be_opened_and_stores_nothing() {
    let (alice, mut bob) = established().await;
    let later = send_id(&alice, &mut bob, b"on the old session", id(9)).await;
    assert!(!starts_session(&later), "a ratchet message of the session");
    bob.profile
        .delete_message_request(&alice.account_id())
        .unwrap();
    let before = every_row_of(&bob);

    let refused = open(&bob, &later);

    assert!(
        matches!(refused, Err(ReceiveError::NoActiveHolder)),
        "{refused:?}"
    );
    assert_eq!(every_row_of(&bob), before);
}

#[tokio::test]
async fn a_ratchet_message_passes_the_refusal_of_strangers_until_its_request_is_deleted() {
    let (alice, mut bob) = established().await;
    let before = send_id(&alice, &mut bob, b"while it is open", id(9)).await;
    let after = send_id(&alice, &mut bob, b"once it is deleted", id(10)).await;
    assert!(!starts_session(&before) && !starts_session(&after));
    bob.profile.set_refuses_strangers(true).unwrap();

    let opened = open(&bob, &before);
    bob.profile
        .delete_message_request(&alice.account_id())
        .unwrap();
    let refused = open(&bob, &after);

    assert_eq!(opened.unwrap().as_slice(), b"while it is open");
    assert!(
        matches!(refused, Err(ReceiveError::StrangerRefused)),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_new_seal_of_a_deleted_text_gets_one_acknowledgement_once_the_sender_is_accepted_and_shows_nothing()
 {
    let (mut alice, mut bob) = bob_read_a_request(&[7]).await;
    bob.profile
        .delete_message_request(&alice.account_id())
        .unwrap();
    super::revoked_support::learn(&bob, &alice, &alice.device_list).unwrap();
    bob.profile.accept_request_for_a_test(&alice.account_id());
    holds_grant_of(&bob, &alice);
    assert_eq!(settle(&bob, &mut alice, None).await, 0, "adding sends none");
    // Alice lost her session with Bob, so her next seal of the text starts a new one.
    alice.profile.delete_contact(&bob.account_id()).unwrap();
    let resealed = send_id(&alice, &mut bob, b"may I?", id(7)).await;
    assert!(starts_session(&resealed));
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));

    let second = open_in(&bob, &mut inbox, &resealed);

    assert!(matches!(second, Err(ReceiveError::AlreadyShown)));
    let due = inbox
        .take_duplicate_ack()
        .expect("the text had reached this device and the sender is accepted: one acknowledgement");
    assert!(queue_ack(&bob, &mut alice, due).await.is_some());
    assert_eq!(
        texts(&bob, &alice),
        Vec::<Vec<u8>>::new(),
        "nothing is shown"
    );
}

/// Whether `owner` holds a request of `from`.
pub(super) fn holds_request_of(owner: &Party, from: &Party) -> bool {
    owner
        .profile
        .request_page(0, REQUEST_PAGE_ROWS)
        .unwrap()
        .rows()
        .iter()
        .any(|request| *request.contact().account_id() == from.account_id())
}

/// Bob holds the requests of `alice` and of a second stranger, and the account of a third that he
/// accepted; each was fetched and answered in this open.
async fn bob_holding_two_requests_and_a_contact() -> (Party, Party, Party, Party) {
    let (alice, bob) = established().await;
    let (carol, dave) = (party("carol", 3).await, party("dave", 3).await);
    learn(&bob, &carol, &carol.device_list).unwrap();
    bob.profile
        .write_request_head_for_a_test(&carol.account_id(), 100)
        .unwrap();
    learn(&bob, &dave, &dave.device_list).unwrap();
    bob.profile.accept_request_for_a_test(&dave.account_id());
    for peer in [&alice, &carol, &dave] {
        fetched_and_answered(&bob, peer);
    }
    (alice, bob, carol, dave)
}

/// Whether `owner` still holds the list fetched and the answer sent for `peer` in this open.
fn remembers(owner: &Party, peer: &Party) -> (bool, bool) {
    (
        owner
            .profile
            .lists_fetched
            .confirm(&peer.remote())
            .is_some(),
        owner
            .profile
            .intro_answers
            .begin(answer_key_of(peer))
            .is_none(),
    )
}

#[tokio::test]
async fn a_deleted_request_is_forgotten_by_the_fetched_lists_and_the_answers_of_this_open() {
    let (alice, bob, carol, dave) = Box::pin(bob_holding_two_requests_and_a_contact()).await;

    bob.profile
        .delete_message_request(&alice.account_id())
        .unwrap();

    assert_eq!(
        remembers(&bob, &alice),
        (false, false),
        "alice is forgotten"
    );
    assert_eq!(
        remembers(&bob, &carol),
        (true, true),
        "another request is kept"
    );
    assert_eq!(remembers(&bob, &dave), (true, true), "a contact is kept");
}

#[tokio::test]
async fn a_delete_of_many_forgets_every_deleted_request_and_no_contact() {
    let (alice, bob, carol, dave) = Box::pin(bob_holding_two_requests_and_a_contact()).await;

    let deleted = bob
        .profile
        .delete_message_requests(
            &bob.profile.listed_request_names_for_a_test(),
            &Closing::never(),
        )
        .unwrap();

    assert_eq!(deleted.removed().len(), 2);
    assert_eq!(remembers(&bob, &alice), (false, false));
    assert_eq!(remembers(&bob, &carol), (false, false));
    assert_eq!(
        remembers(&bob, &dave),
        (true, true),
        "an accepted account is kept"
    );
}

#[tokio::test]
async fn a_delete_of_many_forgets_no_request_that_was_not_named() {
    let (alice, bob, carol, _dave) = Box::pin(bob_holding_two_requests_and_a_contact()).await;
    let named = bob.profile.listed_request_names_for_a_test();
    bob.profile
        .delete_message_request(&carol.account_id())
        .unwrap();
    // The request of Carol is a newer one now, which the names do not mean.
    learn(&bob, &carol, &carol.device_list).unwrap();
    bob.profile
        .write_request_head_for_a_test(&carol.account_id(), 101)
        .unwrap();
    fetched_and_answered(&bob, &carol);

    let deleted = bob
        .profile
        .delete_message_requests(&named, &Closing::never())
        .unwrap();

    assert_eq!(deleted.removed(), [alice.account_id()]);
    assert_eq!(deleted.gone(), 1);
    assert_eq!(remembers(&bob, &alice), (false, false));
    assert_eq!(remembers(&bob, &carol), (true, true), "it was not deleted");
    assert!(holds_request_of(&bob, &carol));
}

#[tokio::test]
async fn a_request_delete_that_rolls_back_forgets_nothing() {
    let (alice, bob, carol, _dave) = Box::pin(bob_holding_two_requests_and_a_contact()).await;
    let named = bob.profile.listed_request_names_for_a_test();
    let fault = fault_hook::set(|| Err(pigeon_store::error::StoreError::BackendFault(None)));

    let one = bob.profile.delete_message_request(&alice.account_id());
    let all = bob
        .profile
        .delete_message_requests(&named, &Closing::never());

    assert!(one.is_err() && all.is_err());
    assert_eq!(remembers(&bob, &alice), (true, true));
    assert_eq!(remembers(&bob, &carol), (true, true));
    drop(fault);
}

#[tokio::test]
async fn a_delete_of_many_that_the_close_stops_deletes_and_forgets_nothing() {
    let (alice, bob, carol, dave) = Box::pin(bob_holding_two_requests_and_a_contact()).await;
    let before = every_row_of(&bob);
    let named = bob.profile.listed_request_names_for_a_test();
    let close = watch::Sender::new(true);
    let asked = Closing::of(close.subscribe());
    let last_handle_gone = Closing::of(watch::Sender::new(false).subscribe());

    for (how, closing) in [("asked", asked), ("last handle gone", last_handle_gone)] {
        let stopped = bob.profile.delete_message_requests(&named, &closing);

        assert_eq!(stopped, Err(DeleteAllError::Stopped), "{how}");
        assert_eq!(every_row_of(&bob), before, "{how}");
        for peer in [&alice, &carol, &dave] {
            assert_eq!(remembers(&bob, peer), (true, true), "{how}");
        }
    }
}

#[tokio::test]
async fn a_close_after_the_last_request_was_removed_does_not_take_the_delete_of_many_back() {
    let (alice, bob, carol, _dave) = Box::pin(bob_holding_two_requests_and_a_contact()).await;
    let named = bob.profile.listed_request_names_for_a_test();
    let close = watch::Sender::new(false);
    let closing = Closing::of(close.subscribe());
    // The hook runs inside the transaction, after the last removal and before the commit.
    let _armed = fault_hook::set(move || {
        close.send_replace(true);
        Ok(())
    });

    let deleted = bob.profile.delete_message_requests(&named, &closing);

    assert!(closing.is_requested(), "the close came before the commit");
    assert_eq!(deleted.unwrap().removed().len(), 2);
    let left = bob.profile.request_page(0, REQUEST_PAGE_ROWS).unwrap();
    assert!(left.rows().is_empty());
    for peer in [&alice, &carol] {
        assert_eq!(remembers(&bob, peer), (false, false));
    }
}

#[tokio::test]
async fn a_shown_text_sealed_again_on_a_new_session_after_the_delete_of_a_contact_is_refused_and_stores_nothing()
 {
    // The delete of an accepted contact keeps the tombstone and the seen ids. When the sender
    // starts a new session the base key is new, so the open succeeds and only the rule of the
    // first message of an account with no request stops the shown text.
    let (alice, mut bob) = established().await;
    bob.profile.accept_request_for_a_test(&alice.account_id());
    bob.profile.delete_contact(&alice.account_id()).unwrap();
    alice.profile.delete_contact(&bob.account_id()).unwrap();
    let again = send_id(&alice, &mut bob, b"first", id(1)).await;
    assert!(starts_session(&again), "a new session");
    let tombstone = format!(
        "contact.tombstone.v1.{}",
        pigeon_crypto::hex::encode(alice.account_id().as_bytes())
    );
    assert!(bob.profile.database.get(&tombstone).unwrap().is_some());
    let before = every_row_of(&bob);
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));

    let refused = open_in(&bob, &mut inbox, &again).err();

    assert!(
        matches!(refused, Some(ReceiveError::AlreadyShown)),
        "{refused:?}"
    );
    assert!(inbox.take_duplicate_ack().is_none());
    assert_eq!(every_row_of(&bob), before, "every row, the tombstone too");
}
