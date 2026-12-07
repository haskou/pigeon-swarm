// SPDX-License-Identifier: AGPL-3.0-only
//! The contacts of a session: added or heard since the account was handed
//! over, in the order they came, each once.

use super::Held;
use crate::backend::chat::calls::Confirm;
use crate::port::chat::AccountKey;

fn key(byte: u8) -> AccountKey {
    AccountKey::new([byte; 32])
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
    assert_eq!(held.waiting(), [(key(1), 10), (key(2), 20)]);
    held.record(key(1), Confirm::Done);
    assert_eq!(held.waiting(), [(key(2), 20)]);
}

#[test]
fn a_contact_with_no_target_is_not_tried_again() {
    // A contact added by name: the library makes no target of it yet (PS-1837),
    // so there is nothing for the tick to try.
    let mut held = Held::default();
    held.hold(key(1), 10);
    held.record(key(1), Confirm::Failed);
    held.record(key(1), Confirm::NoTarget);
    assert_eq!(held.waiting(), []);
    assert_eq!(held.listed(), [(key(1), 10)]);
}

#[test]
fn a_contact_that_proved_to_be_another_account_is_forgotten_and_not_tried_again() {
    let mut held = Held::default();
    held.hold(key(1), 10);
    held.record(key(1), Confirm::Failed);
    held.record(key(1), Confirm::OtherAccount);
    assert_eq!(held.waiting(), []);
    assert_eq!(held.listed(), []);
    // A key that is not held does not wait.
    held.record(key(3), Confirm::Failed);
    assert_eq!(held.waiting(), []);
}

#[test]
fn a_sender_the_library_named_is_heard_after_the_contacts_that_came_before() {
    let own = key(9);
    let mut held = Held::default();
    held.hold(key(1), 10);
    assert!(held.hear(key(2), 20, own));
    // A sender held already keeps its place.
    assert!(!held.hear(key(1), 11, own));
    assert_eq!(held.listed(), [(key(1), 10), (key(2), 20)]);
}

#[test]
fn a_message_of_an_own_device_holds_no_contact() {
    // The library names the own account as the sender of a message of a
    // linked device: it is never a contact.
    let own = key(9);
    let mut held = Held::default();
    assert!(!held.hear(own, 90, own));
    assert_eq!(held.listed(), []);
}
