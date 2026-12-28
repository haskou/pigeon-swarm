// SPDX-License-Identifier: AGPL-3.0-only
//! The revisions of the order of the contact list, on the accounts of the test mothers alone: a
//! test fails when an order that changed keeps its revision, which is what would let an old
//! cursor skip a contact.

use pigeon_crypto::mothers;

use super::Revisions;
use crate::identifiers::AccountId;

/// The number of the owner thread of these tests.
const OWNER: u64 = 7;

fn accounts() -> [AccountId; 3] {
    [
        mothers::account_keys_a(),
        mothers::account_keys_b(),
        mothers::account_keys_c(),
    ]
    .map(|keys| AccountId::from_crypto(*keys.unwrap().account_id()))
}

#[test]
fn a_list_with_no_contact_has_the_revision_of_a_thread_that_read_no_list() {
    let mut revisions = Revisions::<AccountId>::new(OWNER);
    let before_any_read = revisions.current();

    assert_eq!(revisions.of(Vec::new()), before_any_read);
}

#[test]
fn an_order_that_is_read_again_keeps_its_revision() {
    let [first, second, _] = accounts();
    let mut revisions = Revisions::new(OWNER);

    let read = revisions.of(vec![first, second]);
    let read_again = revisions.of(vec![first, second]);

    assert_eq!(read_again, read);
    assert_eq!(revisions.current(), read);
}

#[test]
fn the_first_list_with_a_contact_has_another_revision_than_the_list_with_none() {
    let [first, ..] = accounts();
    let mut revisions = Revisions::new(OWNER);
    let empty = revisions.current();

    assert_ne!(revisions.of(vec![first]), empty);
}

#[test]
fn an_account_more_gives_a_new_revision() {
    let [first, second, third] = accounts();
    let mut revisions = Revisions::new(OWNER);
    let before = revisions.of(vec![first, second]);

    assert_ne!(revisions.of(vec![first, second, third]), before);
}

#[test]
fn an_account_less_gives_a_new_revision() {
    let [first, second, _] = accounts();
    let mut revisions = Revisions::new(OWNER);
    let before = revisions.of(vec![first, second]);

    assert_ne!(revisions.of(vec![first]), before);
}

#[test]
fn the_same_accounts_in_another_order_give_a_new_revision() {
    let [first, second, _] = accounts();
    let mut revisions = Revisions::new(OWNER);
    let before = revisions.of(vec![first, second]);

    assert_ne!(revisions.of(vec![second, first]), before);
}

#[test]
fn an_order_that_comes_back_gets_a_revision_that_no_earlier_order_had() {
    let [first, second, _] = accounts();
    let mut revisions = Revisions::new(OWNER);
    let once = revisions.of(vec![first, second]);
    let between = revisions.of(vec![second, first]);

    let back = revisions.of(vec![first, second]);

    assert_ne!(back, once);
    assert_ne!(back, between);
}

#[test]
fn the_same_order_in_two_owner_threads_has_two_revisions() {
    let [first, ..] = accounts();

    let here = Revisions::new(OWNER).of(vec![first]);
    let there = Revisions::new(OWNER + 1).of(vec![first]);

    assert_ne!(here, there);
}
