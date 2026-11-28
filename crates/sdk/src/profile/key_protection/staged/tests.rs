// SPDX-License-Identifier: AGPL-3.0-only
//! The classification of a failed key-file write, the one rule that decides what
//! the staged creation undoes and whether the password-only choice may follow.
//! The creation steps themselves are proved end to end in
//! `profile::tests::key_protection::staged_creation` and
//! `new_device_draft::tests::staged_creation`.

use std::io;

use super::*;

#[test]
fn a_refusal_of_the_attempt_list_or_of_a_locator_is_refused_before_the_first_write() {
    for error in [
        KeyFileError::AttemptListFull,
        KeyFileError::AttemptListMalformed,
        KeyFileError::AttemptAlreadyListed,
        KeyFileError::AttemptNotListed,
        KeyFileError::LocatorUnusable,
        KeyFileError::LockOfAnotherDatabase,
        KeyFileError::KindMismatch,
    ] {
        assert_eq!(
            step_of_the_key_file_write(&StoreError::KeyFile(error)),
            FailedAt::KeyFileRefused,
            "{error:?}"
        );
    }
}

#[test]
fn another_creators_key_file_is_a_lost_race() {
    assert_eq!(
        step_of_the_key_file_write(&StoreError::KeyFile(KeyFileError::AlreadyExists)),
        FailedAt::KeyFileLost
    );
}

#[test]
fn a_failure_of_the_disk_is_a_key_file_that_may_be_there() {
    assert_eq!(
        step_of_the_key_file_write(&StoreError::from(io::Error::other("disk full"))),
        FailedAt::KeyFileBegun
    );
    assert_eq!(
        step_of_the_key_file_write(&StoreError::DatabaseFile),
        FailedAt::KeyFileBegun
    );
}
