// SPDX-License-Identifier: AGPL-3.0-only
//! What one request may hold: at most 64 live base keys and at most 262 144 bytes of session
//! rows, each refused for good with nothing stored.

use pigeon_core::base_key_list::REQUEST_BASE_KEY_CAP;
use pigeon_core::message_requests::SESSION_BYTES_BOUND;
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_store::sessions::row_name;

use super::*;

/// The row of the session of another device of the account of `from`, filled to `bytes`.
fn plant_session_of_another_device(bob: &Receiver, from: &Sender, bytes: u64) {
    let other = sender_as_device("stranger0", 2);
    assert_eq!(other.account_id(), from.account_id());
    let name = row_name(&SessionRecordAddress::of(&other.device.remote).unwrap());
    plant_row_in(
        &bob.profile,
        &name,
        &vec![0; usize::try_from(bytes).unwrap()],
    );
}

#[test]
fn the_sixty_fifth_live_base_key_is_refused_for_good_and_nothing_is_stored() {
    let bob = bob(0);
    let from = stranger(0);
    for number in 0..REQUEST_BASE_KEY_CAP {
        let message = bob.first_message_from(&from, 0, b"one more state");
        let opened = open_at(&bob, &message, 10 + number as u64);
        assert!(opened.is_ok(), "state {number}: {opened:?}");
    }
    assert_eq!(seen_base_key_rows(&bob), REQUEST_BASE_KEY_CAP);
    let before = every_row(&bob);
    let message = bob.first_message_from(&from, 0, b"one too many");

    let refused = open_at(&bob, &message, 1_000);

    assert!(
        matches!(refused, Err(ReceiveError::BaseKeysFull)),
        "{refused:?}"
    );
    assert_eq!(every_row(&bob), before);
}

#[test]
fn a_first_message_that_takes_the_session_rows_over_the_byte_bound_is_refused_for_good() {
    let bob = bob(2);
    let from = stranger(0);
    plant_session_of_another_device(&bob, &from, SESSION_BYTES_BOUND);
    let before = every_row(&bob);
    let message = bob.first_message_from(&from, 0, b"too much state");

    let refused = open_at(&bob, &message, 10);

    assert!(
        matches!(refused, Err(ReceiveError::RequestSessionTooLarge)),
        "{refused:?}"
    );
    assert_eq!(every_row(&bob), before);
    assert!(!holds_contact(&bob, &from));
}

#[test]
fn a_fresh_request_with_forty_nine_follow_up_texts_stays_far_below_the_byte_bound() {
    let bob = bob(2);
    let from = stranger(0);
    let mut conversation = bob.conversation(&from, 0);
    for number in 0..50_u64 {
        let message = from.seal(&mut conversation, format!("text {number}").as_bytes());
        assert!(
            open_at(&bob, &message, 10 + number).is_ok(),
            "text {number}"
        );
    }
    assert!(
        session_bytes(&bob, &from) < SESSION_BYTES_BOUND / 8,
        "{}",
        session_bytes(&bob, &from)
    );
}
