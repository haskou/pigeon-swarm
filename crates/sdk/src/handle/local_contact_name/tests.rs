// SPDX-License-Identifier: AGPL-3.0-only
//! What the checked name reports that no flow through the handle shows: each refusal of the store
//! rule has its own error and the text comes back as it was made. The rule and its bounds are
//! held at the store (`pigeon_store::local_names`).

use super::*;

#[test]
fn a_name_gives_back_the_text_it_was_made_with() {
    let name = LocalContactName::new("Mamá 🕊").unwrap();
    assert_eq!(name.as_str(), "Mamá 🕊");
}

#[test]
fn an_empty_text_is_the_empty_error() {
    assert_eq!(
        LocalContactName::new("").err(),
        Some(LocalContactNameError::Empty)
    );
}

#[test]
fn a_text_over_the_display_name_cap_is_the_too_long_error() {
    assert_eq!(
        LocalContactName::new(&"n".repeat(129)).err(),
        Some(LocalContactNameError::TooLong)
    );
}

#[test]
fn a_text_with_a_control_character_is_the_control_character_error() {
    assert_eq!(
        LocalContactName::new("a\u{1b}[31mb").err(),
        Some(LocalContactNameError::ControlCharacter)
    );
}

#[test]
fn the_errors_carry_no_text() {
    for error in [
        LocalContactNameError::Empty,
        LocalContactNameError::TooLong,
        LocalContactNameError::ControlCharacter,
    ] {
        assert!(error.to_string().starts_with("the local name"), "{error}");
    }
}
