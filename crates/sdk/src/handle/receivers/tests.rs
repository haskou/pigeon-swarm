// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of the table of receivers: one per network, at most `MAX_NETWORKS`, ids never reused.

use super::{HandleError, MAX_NETWORKS, ReceiverIds, ensure_room};

#[test]
fn a_network_with_a_live_receiver_is_refused_first() {
    assert!(matches!(
        ensure_room(true, 0),
        Err(HandleError::ReceiverExists)
    ));
    assert!(matches!(
        ensure_room(true, MAX_NETWORKS),
        Err(HandleError::ReceiverExists)
    ));
}

#[test]
fn the_table_has_room_up_to_one_below_max_networks_and_not_at_it() {
    assert!(ensure_room(false, MAX_NETWORKS - 1).is_ok());
    assert!(matches!(
        ensure_room(false, MAX_NETWORKS),
        Err(HandleError::ReceiverLimit)
    ));
}

#[test]
fn ids_count_up_and_are_never_reused() {
    let mut ids = ReceiverIds::of_a_new_owner();
    let first = ids.mint().unwrap();
    let second = ids.mint().unwrap();
    assert_ne!(first, second);
    assert!(first < second);
}

#[test]
fn the_ids_of_two_owners_differ() {
    let (first, second) = (
        ReceiverIds::of_a_new_owner().mint().unwrap(),
        ReceiverIds::of_a_new_owner().mint().unwrap(),
    );
    assert_ne!(first, second, "number 0 of two owners is not the same id");
}

#[test]
fn a_spent_counter_mints_nothing_and_does_not_wrap() {
    let mut ids = ReceiverIds::of_a_new_owner();
    ids.next = u64::MAX - 1;
    assert!(ids.mint().is_some(), "the last id below the cap");
    assert!(ids.mint().is_none(), "the counter is spent");
    assert!(ids.mint().is_none(), "and stays spent: no wrap to 0");
}
