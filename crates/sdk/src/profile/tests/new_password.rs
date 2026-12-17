// SPDX-License-Identifier: AGPL-3.0-only
//! A new password reaches the rules of `pigeon_crypto::password` on every
//! path that sets one, and a refused character comes back with its position:
//! one wiring test per path (the rules themselves are tested in crypto).

use std::num::NonZeroUsize;

use super::*;
use crate::error::PasswordCause;
use crate::profile::environment::ProfileEnvironment;
use crate::profile::{PasswordRefusal, PasswordRefusalKind};

/// Fifteen scalar values or more, with a private-use character third.
const WITH_A_PRIVATE_USE_CHARACTER: &str = "ab\u{E000} and more typed words";

/// Fourteen scalar values: one below the floor.
const ONE_BELOW_THE_FLOOR: &str = "fourteen chars";

#[test]
fn a_creation_names_the_position_of_a_character_a_new_password_cannot_hold() {
    let directory = tempfile::tempdir().unwrap();

    let error = Profile::open_or_create(
        &database_path(&directory),
        WITH_A_PRIVATE_USE_CHARACTER.as_bytes(),
        SEED,
    )
    .err()
    .unwrap();

    assert_eq!(error.refused_character_position(), NonZeroUsize::new(3));
    assert_eq!(file_names(directory.path()), Vec::<String>::new());
}

#[test]
fn a_creation_refuses_a_password_below_the_floor_before_any_file_is_written() {
    assert_eq!(ONE_BELOW_THE_FLOOR.chars().count(), 14);
    let directory = tempfile::tempdir().unwrap();

    let error = Profile::open_or_create(
        &database_path(&directory),
        ONE_BELOW_THE_FLOOR.as_bytes(),
        SEED,
    )
    .err()
    .unwrap();

    assert!(matches!(
        error,
        ProfileError::Password(PasswordRefusal {
            cause: PasswordCause(PasswordError::TooShort),
            position: None,
        })
    ));
    assert_eq!(file_names(directory.path()), Vec::<String>::new());
}

#[test]
fn the_check_of_a_new_profile_names_the_position_and_refuses_a_short_password() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let environment = ProfileEnvironment::for_open();

    let refused =
        Profile::check_new_in(&path, WITH_A_PRIVATE_USE_CHARACTER.as_bytes(), &environment)
            .err()
            .unwrap();
    let short = Profile::check_new_in(&path, ONE_BELOW_THE_FLOOR.as_bytes(), &environment)
        .err()
        .unwrap();

    assert_eq!(refused.refused_character_position(), NonZeroUsize::new(3));
    assert!(matches!(
        short,
        ProfileError::Password(PasswordRefusal {
            cause: PasswordCause(PasswordError::TooShort),
            ..
        })
    ));
    assert!(Profile::check_new_in(&path, PASSWORD.as_bytes(), &environment).is_ok());
}

/// Each kind of a refused new password reaches the client through
/// [`ProfileError::password_refusal_kind`], and an accepted one gives none.
#[test]
fn the_check_of_a_new_profile_gives_the_kind_of_each_refusal() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let environment = ProfileEnvironment::for_open();
    let kind = |typed: &[u8]| {
        Profile::check_new_in(&path, typed, &environment)
            .err()
            .map(|error| error.password_refusal_kind())
    };
    let too_long = "a".repeat(1025);

    assert_eq!(kind(b""), Some(Some(PasswordRefusalKind::Empty)));
    assert_eq!(
        kind(ONE_BELOW_THE_FLOOR.as_bytes()),
        Some(Some(PasswordRefusalKind::TooShort))
    );
    assert_eq!(
        kind(too_long.as_bytes()),
        Some(Some(PasswordRefusalKind::TooLong))
    );
    assert_eq!(
        kind(WITH_A_PRIVATE_USE_CHARACTER.as_bytes()),
        Some(Some(PasswordRefusalKind::CharacterNotAllowed))
    );
    assert_eq!(kind(PASSWORD.as_bytes()), None, "an accepted password");
}

/// An error that is no password refusal has no kind.
#[test]
fn an_error_that_is_no_password_refusal_has_no_kind() {
    let error = ProfileError::from(pigeon_crypto::error::SeedError::WrongLength);

    assert_eq!(error.password_refusal_kind(), None);
}
