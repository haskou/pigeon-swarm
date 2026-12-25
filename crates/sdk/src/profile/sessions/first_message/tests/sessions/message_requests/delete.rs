// SPDX-License-Identifier: AGPL-3.0-only
//! A request the user deleted, and the copies of its sender that arrive later (ADR 0021 section
//! 2.7): the delete removes every record the request made and keeps the ids of the texts shown, so
//! a copy of a text that was shown builds no request again and stores nothing, while a fresh text
//! on a new session builds a new one. A first message that has no text builds none
//! (`request_without_text.rs`).

use pigeon_core::{error::CoreError, outbound::OutboundConversation};
use pigeon_crypto::error::CryptoError;

use super::*;
use crate::{closing::Closing, error::CoreCause};

/// The profile clock moves forward to `seconds` after the first second.
fn at_time(bob: &Bob, seconds: u64) {
    let moved = seconds
        .checked_sub(bob.elapsed.get())
        .expect("the clock only moves forward");
    bob.clock.advance(Duration::from_secs(moved));
    bob.elapsed.set(seconds);
}

/// Bob, who has no one-time prekey, opened the first message of `from` at 10 seconds, deleted the
/// request at 20 and holds nothing of it. Returns the message.
fn opened_and_deleted(bob: &Bob, from: &Sender) -> Vec<u8> {
    let message = bob.first_message_from(from, 0, b"may I write to you?");
    assert!(open_at(bob, &message, 10).is_ok());
    assert!(holds_request(bob, from));
    at_time(bob, 20);
    bob.profile
        .delete_message_request(&from.account_id())
        .unwrap();
    assert!(!holds_request(bob, from));
    assert!(!holds_contact(bob, from));
    message
}

#[test]
fn a_deleted_request_leaves_no_row_but_the_ids_and_no_tombstone_and_touches_no_other_request() {
    let bob = bob(0);
    let (deleted, other) = (stranger(0), stranger(1));
    arrives(&bob, &other, 0, 5);
    let other_rows = |bob: &Bob| -> Vec<(String, Vec<u8>)> {
        every_row(bob)
            .into_iter()
            .filter(|(name, _)| name.contains(&digits(&other)))
            .collect()
    };
    let other_before = other_rows(&bob);
    assert_ne!(other_before.len(), 0);
    let other_keys = seen_base_key_rows(&bob);
    assert!(other_keys > 0);
    opened_and_deleted(&bob, &deleted);

    let after = every_row(&bob);

    let left: Vec<&String> = after
        .iter()
        .map(|(name, _)| name)
        .filter(|name| name.contains(&digits(&deleted)))
        .collect();
    assert!(
        left.iter().all(|name| name.starts_with("seen-message.")),
        "only the seen ids stay under the account: {left:?}"
    );
    assert!(!left.is_empty(), "the id of the shown text stays");
    assert_eq!(session_bytes(&bob, &deleted), 0);
    assert_eq!(
        seen_base_key_rows(&bob),
        other_keys,
        "the base keys of the deleted request went, those of the other stay (rows named by key)"
    );
    assert_eq!(other_rows(&bob), other_before, "the other request is whole");
    assert!(holds_request(&bob, &other));
}

#[test]
fn a_replay_of_the_deleted_text_builds_no_request_stores_nothing_and_acknowledges_nothing() {
    let bob = bob(0);
    let from = stranger(0);
    let message = opened_and_deleted(&bob, &from);
    let before = every_row(&bob);
    let mut inbox = bob.profile.inbox(clock());
    at_time(&bob, 30);

    let replayed = inbox.read(&bob.device.account, &message);

    assert!(
        matches!(replayed, Err(ReceiveError::AlreadyShown)),
        "{replayed:?}"
    );
    assert!(inbox.take_duplicate_ack().is_none());
    assert!(!holds_request(&bob, &from));
    assert!(!holds_contact(&bob, &from));
    assert_eq!(every_row(&bob), before, "the commit rolled back whole");
    assert_eq!(outbox_rows(&bob, &from), 0);
}

#[test]
fn a_fresh_text_of_the_deleted_sender_builds_a_new_request_on_a_new_session() {
    let bob = bob(0);
    let from = stranger(0);
    opened_and_deleted(&bob, &from);

    let fresh = bob.first_message_from(&from, 0, b"I am still here");
    let opened = open_at(&bob, &fresh, 40);

    assert_eq!(opened.unwrap().as_slice(), b"I am still here");
    let head = head_of(&bob, &from).expect("a new request");
    assert_eq!(head.first_seen(), at(40), "first seen at the new text");
    assert!(session_bytes(&bob, &from) > 0, "on a new session");
    assert_eq!(request_count(&bob), 1);
}

#[test]
fn a_first_message_whose_time_is_ahead_of_the_clock_builds_no_request_and_stores_nothing() {
    let slow = ManualClock::at_unix_secs(crate::test_network::SENT_MS / 1000 - 2 * 3600);
    let environment = ProfileEnvironment::for_open().with_wall_clock(slow.wall_clock());
    let bob = Bob {
        receiver: receiver_in(0, 1, &environment),
        clock: slow,
        elapsed: Cell::new(0),
    };
    let from = stranger(0);
    let before = every_row(&bob);
    let message = bob.first_message_from(&from, 0, b"from the future");

    let refused = open_at(&bob, &message, 0);

    assert!(
        matches!(refused, Err(ReceiveError::SenderTimeAhead)),
        "{refused:?}"
    );
    assert!(!holds_request(&bob, &from));
    assert_eq!(every_row(&bob), before);
}

#[test]
fn a_replay_of_a_deleted_text_at_a_full_cap_takes_no_slot_and_evicts_nobody() {
    let _cap = lower_request_cap(2);
    let bob = bob(0);
    let (first, second, third) = (stranger(0), stranger(1), stranger(2));
    let message = opened_and_deleted(&bob, &first);
    arrives(&bob, &second, 0, 25);
    arrives(&bob, &third, 0, 26);
    assert_eq!(request_count(&bob), 2, "the cap is full");

    let replayed = open_at(&bob, &message, 30);

    assert!(matches!(replayed, Err(ReceiveError::AlreadyShown)));
    assert!(!holds_request(&bob, &first));
    assert!(
        holds_request(&bob, &second) && holds_request(&bob, &third),
        "the oldest request was not evicted to make room for a replay"
    );
}

#[test]
fn a_replay_after_the_delete_of_a_contact_is_refused_at_the_open_and_keeps_its_tombstone() {
    let bob = bob(0);
    let from = stranger(0);
    let message = bob.first_message_from(&from, 0, b"may I write to you?");
    assert!(open_at(&bob, &message, 10).is_ok());
    bob.profile.accept_request_for_a_test(&from.account_id());
    at_time(&bob, 20);
    bob.profile.delete_contact(&from.account_id()).unwrap();
    let tombstone = format!("contact.tombstone.v1.{}", digits(&from));
    assert!(bob.profile.database.get(&tombstone).unwrap().is_some());
    let before = every_row(&bob);

    let replayed = open_at(&bob, &message, 30);

    // The delete of a contact keeps the seen base keys, so the replay is stopped at the open,
    // before any rule of the request: it never reaches a store step that could write a contact.
    assert!(
        matches!(
            &replayed,
            Err(ReceiveError::Core(CoreCause(CoreError::Crypto(
                CryptoError::DuplicateMessage
            ))))
        ),
        "{replayed:?}"
    );
    assert_eq!(every_row(&bob), before, "the tombstone and every row stay");
}

#[test]
fn a_fault_inside_the_delete_of_one_or_of_many_leaves_every_row_and_the_next_delete_succeeds() {
    let bob = bob(0);
    let (first, second) = (stranger(0), stranger(1));
    arrives(&bob, &first, 0, 10);
    arrives(&bob, &second, 0, 20);
    let before = every_row(&bob);
    let named = bob.profile.listed_request_names_for_a_test();
    {
        let _armed = crate::profile::contact_deletion::fault_hook::set(|| {
            Err(pigeon_store::error::StoreError::ReservedRecordName)
        });

        let one = bob.profile.delete_message_request(&first.account_id());
        let all = bob
            .profile
            .delete_message_requests(&named, &Closing::never());

        assert!(matches!(one, Err(crate::error::DeleteRequestError::Sdk(_))));
        assert!(all.is_err());
        assert_eq!(every_row(&bob), before, "a crash before the commit");
    }

    let deleted = bob
        .profile
        .delete_message_requests(&named, &Closing::never())
        .unwrap();

    assert_eq!(deleted.removed().len(), 2);
    assert_eq!(request_count(&bob), 0, "a delete that returned is durable");
    assert!(!holds_contact(&bob, &first));
    assert!(!holds_contact(&bob, &second));
}

/// The first message of `from` on one session, opened by `bob` at 10 seconds and its request
/// deleted at 20; returns the session and the sender, to seal the next text on the same session.
fn session_deleted_after_its_first_message(bob: &Bob, from: &Sender) -> OutboundConversation {
    let mut session = bob.conversation(from, 0);
    let first = from.seal(&mut session, b"first of the session");
    assert!(open_at(bob, &first, 10).is_ok());
    at_time(bob, 20);
    bob.profile
        .delete_message_request(&from.account_id())
        .unwrap();
    assert!(!holds_request(bob, from));
    session
}

#[test]
fn a_later_text_on_the_last_resort_session_of_a_deleted_request_starts_a_new_request() {
    // No one-time prekey is published, so the first message is on the last-resort prekey: the
    // session it started has nothing spent, and the sender has had no reply, so its next text
    // starts the session again. The delete removed the base key, so the text is new to this device.
    let bob = bob(0);
    let from = stranger(0);
    let mut session = session_deleted_after_its_first_message(&bob, &from);
    let next = from.seal(&mut session, b"next on the same session");

    let opened = open_at(&bob, &next, 40);

    assert_eq!(opened.unwrap().as_slice(), b"next on the same session");
    assert!(holds_request(&bob, &from), "a fresh text makes a request");
}

#[test]
fn a_later_text_on_a_one_time_prekey_session_of_a_deleted_request_does_not_open_and_stores_nothing()
{
    let bob = bob(2);
    let from = stranger(0);
    let mut session = session_deleted_after_its_first_message(&bob, &from);
    let next = from.seal(&mut session, b"next on the same session");
    let before = every_row(&bob);

    let refused = open_at(&bob, &next, 40);

    assert!(
        matches!(
            &refused,
            Err(ReceiveError::Core(CoreCause(CoreError::Crypto(
                CryptoError::DecryptionFailed
            ))))
        ),
        "the prekey of the session is spent: {refused:?}"
    );
    assert!(!holds_request(&bob, &from));
    assert_eq!(every_row(&bob), before);
}
