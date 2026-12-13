// SPDX-License-Identifier: AGPL-3.0-only
//! The count of streams per connection: a slot is taken before a stream is
//! read, a cap holds, and a dropped slot is given back.

use std::sync::Arc;

use super::super::slots::Slots;

#[test]
fn a_slot_is_taken_up_to_the_cap_and_no_further() {
    let slots = Arc::new(Slots::default());
    let first = slots.try_take(2).expect("the first slot");
    let second = slots.try_take(2).expect("the second slot");
    assert!(slots.try_take(2).is_none());
    drop(first);
    assert!(slots.try_take(2).is_some());
    drop(second);
}

#[test]
fn a_cap_of_zero_gives_no_slot() {
    assert!(Arc::new(Slots::default()).try_take(0).is_none());
}

#[test]
fn a_dropped_slot_gives_its_place_back() {
    let slots = Arc::new(Slots::default());
    let slot = slots.try_take(1).expect("the slot");
    assert!(slots.try_take(1).is_none());
    drop(slot);
    assert!(slots.try_take(1).is_some());
}
