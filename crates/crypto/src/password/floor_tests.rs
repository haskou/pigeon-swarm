// SPDX-License-Identifier: AGPL-3.0-only
//! The floor of a new password and the one scan of the code points a new
//! password cannot hold (ADR 0002 section 2.2.1).

use std::num::NonZeroUsize;

use super::{NEW_PASSWORD_MIN_SCALAR_VALUES, Password, first_unassigned_position};
use crate::error::PasswordError;

fn position(value: usize) -> Option<NonZeroUsize> {
    NonZeroUsize::new(value)
}

#[test]
fn the_floor_is_fifteen_scalar_values() {
    assert_eq!(NEW_PASSWORD_MIN_SCALAR_VALUES, 15);
}

#[test]
fn a_new_password_of_fourteen_scalar_values_is_refused_and_fifteen_is_taken() {
    let fourteen = "a".repeat(14);
    let fifteen = "a".repeat(15);

    assert_eq!(
        Password::for_set(&fourteen).err(),
        Some(PasswordError::TooShort)
    );
    assert_eq!(Password::for_set(&fifteen).map(|p| p.len()).ok(), Some(15));
    // One past the floor is taken too: the floor is not an exact length.
    assert!(Password::for_set(&"a".repeat(16)).is_ok());
}

/// The floor counts scalar values after NFKC: fifteen typed scalar values
/// that NFKC composes to fourteen are refused, and the same text typed
/// precomposed is fourteen as well.
#[test]
fn fifteen_typed_scalar_values_that_nfkc_shortens_to_fourteen_are_refused() {
    let decomposed = format!("e\u{301}{}", "a".repeat(13));
    assert_eq!(decomposed.chars().count(), 15);

    assert_eq!(
        Password::for_set(&decomposed).err(),
        Some(PasswordError::TooShort)
    );
    let precomposed = format!("\u{e9}{}", "a".repeat(14));
    assert!(Password::for_set(&precomposed).is_ok());
}

/// Scalar values, never graphemes: eight letters each with a combining mark
/// that NFKC keeps apart are sixteen scalar values and eight graphemes, and
/// eight ligatures that NFKC expands are sixteen letters.
#[test]
fn the_floor_counts_scalar_values_after_nfkc_never_graphemes_or_typed_characters() {
    let marked = "a\u{332}".repeat(8);
    let ligatures = "\u{FB01}".repeat(8);

    assert!(Password::for_set(&marked).is_ok());
    assert!(Password::for_set(&ligatures).is_ok());
    let seven_ligatures = "\u{FB01}".repeat(7);
    assert_eq!(
        Password::for_set(&seven_ligatures).err(),
        Some(PasswordError::TooShort)
    );
}

/// The floor is a set-time rule: an unlock takes any length, and the empty
/// password stays `Empty` at both.
#[test]
fn an_unlock_takes_a_short_password_and_the_empty_one_stays_empty() {
    assert!(Password::for_unlock("a").is_ok());
    assert!(Password::for_unlock(&"a".repeat(14)).is_ok());
    assert_eq!(Password::for_set("").err(), Some(PasswordError::Empty));
    assert_eq!(Password::for_unlock("").err(), Some(PasswordError::Empty));
}

#[test]
fn a_private_use_character_at_position_three_is_at_three() {
    assert_eq!(first_unassigned_position("ab\u{E000}cd"), position(3));
}

#[test]
fn a_noncharacter_is_found_at_its_position_and_the_first_one_counts() {
    assert_eq!(first_unassigned_position("\u{FFFF}"), position(1));
    assert_eq!(first_unassigned_position("abc\u{FDD0}"), position(4));
    assert_eq!(first_unassigned_position("a\u{E000}b\u{0378}"), position(2));
}

/// The position counts code points as typed: a two-byte and a four-byte
/// character before the refused one count one each.
#[test]
fn a_character_after_a_two_byte_or_four_byte_one_is_counted_in_code_points() {
    assert_eq!(first_unassigned_position("\u{e9}\u{E000}"), position(2));
    assert_eq!(first_unassigned_position("\u{1F600}x\u{E000}"), position(3));
    // Before NFKC: the ligature that NFKC expands still counts one.
    assert_eq!(first_unassigned_position("\u{FB01}\u{E000}"), position(2));
}

#[test]
fn a_text_with_no_such_character_has_no_position() {
    assert_eq!(first_unassigned_position("an ordinary new password"), None);
    assert_eq!(first_unassigned_position(""), None);
}

/// One rule: `for_set` refuses a character exactly where the scan finds one,
/// over one table of inputs (each long enough for the floor).
#[test]
fn for_set_and_the_scan_agree_over_one_table_of_inputs() {
    let padding = "a".repeat(NEW_PASSWORD_MIN_SCALAR_VALUES);
    let inputs = [
        "",
        "\u{0378}",
        "\u{E000}",
        "\u{F8FF}",
        "\u{FFFF}",
        "\u{FDD0}",
        "\u{10FFFF}",
        "\u{E0080}",
        "\u{F0000}",
        "\u{e9}",
        "e\u{301}",
        "\u{FB01}",
        "\u{1F600}",
        "\u{0}",
        " ",
    ];
    for input in inputs {
        let typed = format!("{padding}{input}");
        let refused = Password::for_set(&typed).err() == Some(PasswordError::UnassignedCodePoint);
        assert_eq!(
            first_unassigned_position(&typed).is_some(),
            refused,
            "U+{:04X?}",
            input.chars().map(u32::from).collect::<Vec<_>>()
        );
        // The refusal of a character comes before the floor, at the same place.
        let short = format!("x{input}");
        assert_eq!(
            Password::for_set(&short).err() == Some(PasswordError::UnassignedCodePoint),
            first_unassigned_position(&short).is_some(),
            "{short:?}"
        );
    }
}
