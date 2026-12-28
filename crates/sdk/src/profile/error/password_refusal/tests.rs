// SPDX-License-Identifier: AGPL-3.0-only
//! The position of a refused character is attached once, only to the refusal
//! of such a character, and is never printed.

use std::num::NonZeroUsize;

use pigeon_crypto::{error::PasswordError, error::SeedError, password::Password};

use super::{PasswordRefusal, ProfileError};
use crate::error::PasswordCause;

/// The refusal `for_set` gives `typed`, as the profile error, named by `typed`.
fn named(typed: &str) -> ProfileError {
    let error = Password::for_set(typed)
        .err()
        .expect("a refused new password");
    ProfileError::from(error).naming_the_refused_character(typed.as_bytes())
}

#[test]
fn the_refusal_of_a_character_names_the_position_the_crypto_scan_finds() {
    let typed = "ab\u{E000} and more words";

    let error = named(typed);

    assert_eq!(error.refused_character_position(), NonZeroUsize::new(3));
    assert!(matches!(
        error,
        ProfileError::Password(PasswordRefusal {
            cause: PasswordCause(PasswordError::UnassignedCodePoint),
            ..
        })
    ));
}

#[test]
fn every_other_refusal_has_no_position_even_with_such_a_character_in_the_text() {
    let short = named("short");
    let empty = named("");
    let seed = ProfileError::from(SeedError::WrongLength)
        .naming_the_refused_character("ab\u{E000}".as_bytes());

    assert!(matches!(
        short,
        ProfileError::Password(PasswordRefusal {
            cause: PasswordCause(PasswordError::TooShort),
            position: None,
        })
    ));
    assert_eq!(empty.refused_character_position(), None);
    assert_eq!(seed.refused_character_position(), None);
    assert!(matches!(seed, ProfileError::Seed(_)));
}

#[test]
fn a_text_that_is_not_utf8_gets_no_position() {
    let refused = ProfileError::from(PasswordError::UnassignedCodePoint);

    let named = refused.naming_the_refused_character(&[0xff, 0xfe]);

    assert_eq!(named.refused_character_position(), None);
}

#[test]
fn neither_the_text_nor_the_debug_form_of_the_refusal_names_the_position() {
    let error = named(&format!("{}\u{E000}", "a".repeat(41)));
    assert_eq!(error.refused_character_position(), NonZeroUsize::new(42));

    let text = error.to_string();
    let debug = format!("{error:?}");

    assert_eq!(text, PasswordError::UnassignedCodePoint.to_string());
    assert!(
        !text.contains("42") && !debug.contains("42"),
        "{text} / {debug}"
    );
    assert!(debug.contains("UnassignedCodePoint"), "{debug}");
}
