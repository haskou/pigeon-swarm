// SPDX-License-Identifier: AGPL-3.0-only
//! A first message that arrives again after its request was evicted. The eviction keeps the seen
//! message ids and drops the seen base keys the list named, so a last-resort first message opens
//! again and rebuilds a request without showing its text a second time; a one-time-prekey first
//! message stays refused because its prekey is spent.

use pigeon_crypto::error::CryptoError;

use super::*;
use crate::error::CoreCause;

/// Bob, whose cap is one, took the first message of `first` and then evicted it for `second`.
fn first_evicted_by_second(bob: &Bob, first: &Sender, second: &Sender, index: usize) -> Vec<u8> {
    let message = bob.first_message_from(first, index, b"may I write to you?");
    assert!(open_at(bob, &message, 10).is_ok());
    arrives(bob, second, index + 1, 20);
    assert!(!holds_request(bob, first));
    message
}

#[test]
fn a_replayed_last_resort_first_message_rebuilds_the_request_and_shows_its_text_no_second_time() {
    let _cap = lower_request_cap(1);
    let bob = bob(0);
    let (first, second) = (stranger(0), stranger(1));
    let message = first_evicted_by_second(&bob, &first, &second, 0);
    assert_eq!(
        seen_base_key_rows(&bob),
        1,
        "only the second sender's key is left"
    );

    let replayed = open_at(&bob, &message, 30);

    assert!(
        matches!(replayed, Err(ReceiveError::AlreadyShown)),
        "{replayed:?}"
    );
    let head = head_of(&bob, &first).expect("the replay rebuilt a request");
    assert_eq!(head.first_seen(), at(30), "first seen at the replay");
    assert_eq!(
        request_count(&bob),
        1,
        "at the cap, the replay evicted the other request"
    );
    assert!(!holds_request(&bob, &second));
    assert!(session_bytes(&bob, &first) > 0);
    assert_eq!(
        bob.profile
            .database
            .names_with_prefix("session.v1.")
            .unwrap()
            .len(),
        1,
        "one session row"
    );
    let listed = bob
        .profile
        .database
        .get(&list_name(&first))
        .unwrap()
        .unwrap();
    assert_eq!(listed[1], 1, "the replayed base key is listed");
    assert_eq!(seen_base_key_rows(&bob), 1);
    assert_eq!(outbox_rows(&bob, &first), 0, "no acknowledgement is queued");
}

#[test]
fn a_replayed_one_time_prekey_first_message_is_refused_by_the_spent_prekey_and_stores_nothing() {
    let _cap = lower_request_cap(1);
    let bob = bob(4);
    let (first, second) = (stranger(0), stranger(1));
    let message = first_evicted_by_second(&bob, &first, &second, 0);
    let before = every_row(&bob);

    let replayed = open_at(&bob, &message, 30);

    assert!(
        matches!(
            replayed,
            Err(ReceiveError::Core(CoreCause(CoreError::Crypto(
                CryptoError::DecryptionFailed
            ))))
        ),
        "{replayed:?}"
    );
    assert_eq!(every_row(&bob), before);
    assert!(holds_request(&bob, &second));
}

#[test]
fn the_replay_of_an_accepted_contacts_first_message_is_still_refused() {
    let _cap = lower_request_cap(1);
    let bob = bob(0);
    let first = stranger(0);
    let message = bob.first_message_from(&first, 0, b"may I write to you?");
    assert!(open_at(&bob, &message, 10).is_ok());
    pigeon_store::correspondents::add(&bob.profile.database, &first.account_id()).unwrap();
    let before = every_row(&bob);

    let replayed = open_at(&bob, &message, 30);

    assert!(
        matches!(
            replayed,
            Err(ReceiveError::Core(CoreCause(CoreError::Crypto(
                CryptoError::DuplicateMessage
            ))))
        ),
        "{replayed:?}"
    );
    assert_eq!(every_row(&bob), before);
}
