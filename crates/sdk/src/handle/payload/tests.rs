// SPDX-License-Identifier: AGPL-3.0-only
//! What the payload types of the handle report that no flow through the handle shows: the bytes of
//! an outgoing text and the refusals of its constructor. The accessors of a linking status are
//! held through the handle, in `handle/tests/linking_status.rs`.

use pigeon_proto::payload_envelope::MAX_TEXT_BYTES;

use super::*;

#[test]
fn the_outgoing_text_gives_back_the_bytes_it_was_made_with() {
    assert_eq!(
        OutgoingText::new(b"hello".to_vec()).unwrap().as_bytes(),
        b"hello"
    );
}

#[test]
fn a_text_of_exactly_the_text_room_is_taken_and_one_byte_more_is_too_long() {
    let taken = OutgoingText::new(vec![b'x'; 257_991]);
    let refused = OutgoingText::new(vec![b'x'; 257_992]);

    assert!(taken.is_ok());
    assert_eq!(MAX_TEXT_BYTES, 257_991);
    assert_eq!(refused.err(), Some(OutgoingTextError::TooLong));
}

#[test]
fn an_empty_text_is_refused() {
    assert_eq!(
        OutgoingText::new(Vec::new()).err(),
        Some(OutgoingTextError::Empty)
    );
}

#[test]
fn a_text_that_is_not_utf8_is_refused() {
    assert_eq!(
        OutgoingText::new(vec![0xE2, 0x82]).err(),
        Some(OutgoingTextError::NotUtf8)
    );
}
