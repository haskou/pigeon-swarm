// SPDX-License-Identifier: AGPL-3.0-only
//! The contacts of a session: added or listed since the account was handed
//! over, in the order they came, each once.

use tokio::time::Instant;

use super::{Held, ListCursors};
use crate::backend::chat::calls::Confirm;
use crate::backend::chat::timing::CONFIRM_WAIT_START;
use crate::port::chat::{AccountKey, ContactsCursor};

fn key(byte: u8) -> AccountKey {
    AccountKey::new([byte; 32])
}

/// The contact of `held` that is tried after `last`, once the first wait of all
/// of them is over.
fn next(held: &Held<u8>, last: Option<AccountKey>) -> Option<AccountKey> {
    held.next_to_confirm(last, Instant::now() + CONFIRM_WAIT_START)
}

#[test]
fn a_new_session_holds_no_contact() {
    let held: Held<u8> = Held::default();
    assert_eq!(held.listed(), []);
    assert_eq!(held.get(&key(1)), None);
}

#[test]
fn contacts_are_listed_in_the_order_they_came_and_once() {
    let mut held = Held::default();
    assert!(held.hold(key(2), 20));
    assert!(held.hold(key(1), 10));
    // A contact held already keeps its place, and its account.
    assert!(!held.hold(key(2), 21));
    assert_eq!(held.listed(), [(key(2), 20), (key(1), 10)]);
    assert_eq!(held.get(&key(1)), Some(&10));
}

#[test]
fn a_contact_that_proved_to_be_another_account_leaves_the_list() {
    let mut held = Held::default();
    held.hold(key(1), 10);
    held.hold(key(2), 20);
    held.hold(key(3), 30);
    held.remove(&key(2));
    assert_eq!(held.listed(), [(key(1), 10), (key(3), 30)]);
    assert_eq!(held.get(&key(2)), None);
    // Held again, it comes last.
    assert!(held.hold(key(2), 20));
    assert_eq!(held.listed(), [(key(1), 10), (key(3), 30), (key(2), 20)]);
}

#[test]
fn a_failed_confirm_waits_for_the_tick_and_a_done_one_does_not() {
    let mut held = Held::default();
    held.hold(key(1), 10);
    held.hold(key(2), 20);
    held.record(key(2), Confirm::Failed);
    held.record(key(1), Confirm::Failed);
    // In the order the contacts came, and the one after the last one tried.
    assert_eq!(next(&held, None), Some(key(1)));
    assert_eq!(next(&held, Some(key(1))), Some(key(2)));
    assert_eq!(next(&held, Some(key(2))), Some(key(1)));
    held.record(key(1), Confirm::Done);
    for last in [None, Some(key(1)), Some(key(2)), Some(key(3))] {
        assert_eq!(next(&held, last), Some(key(2)));
    }
    // Before the wait is over none is tried.
    assert_eq!(held.next_to_confirm(None, Instant::now()), None);
}

#[test]
fn a_contact_with_no_target_is_not_tried_again() {
    // The library holds it as a contact no more, so there is nothing for the
    // tick to try.
    let mut held = Held::default();
    held.hold(key(1), 10);
    held.record(key(1), Confirm::Failed);
    held.record(key(1), Confirm::NoTarget);
    assert_eq!(next(&held, None), None);
    assert_eq!(held.listed(), [(key(1), 10)]);
}

#[test]
fn a_contact_that_proved_to_be_another_account_is_forgotten_and_not_tried_again() {
    let mut held = Held::default();
    held.hold(key(1), 10);
    held.record(key(1), Confirm::Failed);
    held.record(key(1), Confirm::OtherAccount);
    assert_eq!(next(&held, None), None);
    assert_eq!(held.listed(), []);
    // A key that is not held does not wait.
    held.record(key(3), Confirm::Failed);
    assert_eq!(next(&held, None), None);
}

#[test]
fn a_cursor_the_ui_was_given_holds_until_a_read_gives_another() {
    let mut cursors = ListCursors::default();
    let first = cursors.keep(Some(10u8)).expect("a cursor");
    assert_eq!(cursors.get(first), Some(10));
    let second = cursors.keep(Some(20)).expect("a cursor");
    assert_ne!(first, second);
    // The cursor of the read before it is stale.
    assert_eq!(cursors.get(first), None);
    assert_eq!(cursors.get(second), Some(20));
}

#[test]
fn a_list_that_ended_leaves_no_cursor_that_holds() {
    let mut cursors = ListCursors::default();
    let first = cursors.keep(Some(10u8)).expect("a cursor");
    assert_eq!(cursors.keep(None), None);
    assert_eq!(cursors.get(first), None);
}

#[test]
fn a_cursor_nobody_gave_does_not_hold() {
    let cursors: ListCursors<u8> = ListCursors::default();
    assert_eq!(cursors.get(ContactsCursor::new(0)), None);
}
