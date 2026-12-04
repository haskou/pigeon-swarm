// SPDX-License-Identifier: AGPL-3.0-only
//! What the payload types of the handle report that no flow through the handle shows: the bytes of
//! an outgoing text. The accessors of a linking status are held through the handle, in
//! `handle/tests/linking_status.rs`.

use super::*;

#[test]
fn the_outgoing_text_gives_back_the_bytes_it_was_made_with() {
    assert_eq!(
        OutgoingText::new(b"hello".to_vec()).unwrap().as_bytes(),
        b"hello"
    );
}

#[test]
fn a_text_of_exactly_the_limit_is_taken_and_one_byte_more_is_too_long() {
    let taken = OutgoingText::new(vec![0; MAX_RATCHET_PAYLOAD_BYTES]);
    let refused = OutgoingText::new(vec![0; MAX_RATCHET_PAYLOAD_BYTES + 1]);

    assert!(taken.is_ok());
    assert_eq!(refused.err(), Some(OutgoingTextError::TooLong));
}
