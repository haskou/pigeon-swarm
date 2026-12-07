// SPDX-License-Identifier: AGPL-3.0-only
//! The stored byte of each attempt, its one encoding and the kind it gives.

use super::*;

#[test]
fn each_attempt_has_its_stored_byte() {
    assert_eq!(Attempt::Control.as_byte(), 0x00);
    assert_eq!(Attempt::First { history_index: 9 }.as_byte(), 0x01);
    assert_eq!(Attempt::Reseal { history_index: 9 }.as_byte(), 0x02);
}

#[test]
fn a_stored_byte_and_index_read_back_as_the_attempt() {
    assert_eq!(Attempt::from_parts(0x00, 0), Some(Attempt::Control));
    assert_eq!(
        Attempt::from_parts(0x01, 7),
        Some(Attempt::First { history_index: 7 })
    );
    assert_eq!(
        Attempt::from_parts(0x02, u64::MAX),
        Some(Attempt::Reseal {
            history_index: u64::MAX
        })
    );
}

#[test]
fn any_other_attempt_byte_is_refused() {
    for byte in 0x03..=u8::MAX {
        assert_eq!(Attempt::from_parts(byte, 0), None, "{byte}");
    }
}

#[test]
fn a_control_copy_with_a_history_index_is_refused() {
    assert_eq!(Attempt::from_parts(0x00, 1), None);
    assert_eq!(Attempt::from_parts(0x00, u64::MAX), None);
}

#[test]
fn the_history_index_of_a_control_copy_is_zero_and_of_a_text_copy_its_own() {
    assert_eq!(Attempt::Control.history_index(), 0);
    assert_eq!(Attempt::First { history_index: 5 }.history_index(), 5);
    assert_eq!(Attempt::Reseal { history_index: 6 }.history_index(), 6);
}

#[test]
fn only_a_control_copy_is_of_the_control_kind_and_a_text_copy_is_of_its_round() {
    assert_eq!(Attempt::Control.kind(), CopyKind::Control);
    assert_eq!(
        Attempt::First { history_index: 0 }.kind(),
        CopyKind::Message(Round::First)
    );
    assert_eq!(
        Attempt::Reseal { history_index: 0 }.kind(),
        CopyKind::Message(Round::Reseal)
    );
}
