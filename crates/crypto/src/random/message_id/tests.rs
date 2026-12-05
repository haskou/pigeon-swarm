// SPDX-License-Identifier: AGPL-3.0-only
//! The id of a queued copy (ADR 0013 row 35): each call draws again from the
//! real operating-system generator; nothing is planted.

use super::*;

#[test]
fn a_message_id_is_16_bytes() {
    assert_eq!(MESSAGE_ID_LEN, 16);
    assert_eq!(message_id_bytes().len(), MESSAGE_ID_LEN);
}

#[test]
fn message_ids_are_drawn_fresh_each_call() {
    let first = message_id_bytes();
    let second = message_id_bytes();
    // Two independent 128-bit draws are equal, or one is all zero, with a
    // chance of about 2^-128: a repeat means the bytes are cached or fixed.
    assert_ne!(first, second, "two calls give two different draws");
    for drawn in [first, second] {
        assert!(
            drawn.iter().any(|byte| *byte != 0),
            "a draw is not all zero"
        );
    }
}

/// A run of draws never repeats an id: the draw keeps no small state.
#[test]
fn a_run_of_draws_holds_no_repeat() {
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..256 {
        assert!(seen.insert(message_id_bytes()), "an id repeated");
    }
}
