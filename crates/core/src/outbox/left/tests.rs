// SPDX-License-Identifier: AGPL-3.0-only
//! The counts and the earliest time of what the outbox still holds for one account.

use super::{AddressToSend, AwaitingCopy, Left};

fn address(copies: usize, due_ms: u64) -> AddressToSend {
    AddressToSend { copies, due_ms }
}

fn awaiting(reseal_due_ms: u64, address_due_ms: u64) -> AwaitingCopy {
    AwaitingCopy {
        reseal_due_ms,
        address_due_ms,
    }
}

#[test]
fn nothing_held_is_empty_and_has_no_time() {
    let left = Left::of(&[], &[]);

    assert!(left.is_empty());
    assert_eq!(
        (left.to_send(), left.awaiting(), left.next_attempt_ms()),
        (0, 0, None)
    );
    assert_eq!(left, Left::default());
}

#[test]
fn the_copies_of_every_address_add_up() {
    let left = Left::of(&[address(2, 500), address(3, 900)], &[]);

    assert_eq!((left.to_send(), left.awaiting()), (5, 0));
    assert!(!left.is_empty());
}

#[test]
fn the_time_is_the_earliest_wait_end_of_an_address_with_copies() {
    let left = Left::of(&[address(1, 900), address(1, 400), address(1, 700)], &[]);

    assert_eq!(left.next_attempt_ms(), Some(400));
}

#[test]
fn an_address_with_no_copy_counts_for_nothing_and_sets_no_time() {
    let left = Left::of(&[address(0, 100), address(1, 900)], &[]);

    assert_eq!((left.to_send(), left.next_attempt_ms()), (1, Some(900)));
    assert!(Left::of(&[address(0, 100)], &[]).is_empty());
    assert_eq!(Left::of(&[address(0, 100)], &[]).next_attempt_ms(), None);
}

#[test]
fn a_copy_awaiting_its_acknowledgement_is_left_and_sets_the_time_of_its_reseal() {
    let left = Left::of(&[], &[awaiting(5_000, 0), awaiting(3_000, 0)]);

    assert_eq!((left.to_send(), left.awaiting()), (0, 2));
    assert!(!left.is_empty());
    assert_eq!(left.next_attempt_ms(), Some(3_000));
}

#[test]
fn a_reseal_waits_for_the_later_of_its_wait_and_the_wait_of_its_address() {
    let reseal_later = Left::of(&[], &[awaiting(5_000, 1_000)]);
    let address_later = Left::of(&[], &[awaiting(1_000, 5_000)]);

    assert_eq!(reseal_later.next_attempt_ms(), Some(5_000));
    assert_eq!(address_later.next_attempt_ms(), Some(5_000));
}

#[test]
fn the_time_is_the_earliest_of_the_sends_and_the_reseals() {
    let send_first = Left::of(&[address(1, 100)], &[awaiting(900, 0)]);
    let reseal_first = Left::of(&[address(1, 900)], &[awaiting(100, 0)]);

    assert_eq!(send_first.next_attempt_ms(), Some(100));
    assert_eq!(reseal_first.next_attempt_ms(), Some(100));
    assert_eq!((send_first.to_send(), send_first.awaiting()), (1, 1));
}
