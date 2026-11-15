// SPDX-License-Identifier: AGPL-3.0-only
//! The fresh bytes of a plain ratchet padded plaintext (ADR 0013 row 31): each
//! call draws again from the real operating-system generator; nothing is
//! planted.

use super::*;

#[test]
fn padding_fresh_bytes_are_drawn_fresh_each_call() {
    let first = padding_fresh_bytes();
    let second = padding_fresh_bytes();
    // Two independent 88-bit draws are equal, or one is all zero, with a
    // chance of about 2^-88: a repeat means the bytes are cached or fixed.
    assert!(
        first.as_bytes() != second.as_bytes(),
        "two calls give two different draws"
    );
    for drawn in [&first, &second] {
        assert!(
            drawn.as_bytes().iter().any(|byte| *byte != 0),
            "a draw is not all zero"
        );
    }
}
