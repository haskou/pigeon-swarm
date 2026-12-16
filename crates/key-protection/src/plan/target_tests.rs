// SPDX-License-Identifier: AGPL-3.0-only
//! The target refusal at the one lock-free read of a profile
//! ([`check_first_run`](super::check_first_run)): a refused target
//! gets [`KeyProtectionError::TargetRefused`] before the password is read, before the
//! key file or the database is looked at and before the credential store is
//! asked.
//!
//! Driven through the seam `check_first_run_after`, which takes the clearance
//! `check_first_run` reads from
//! `pigeon_platform::target_gate::clear_this_build`; a refused clearance is the
//! unit value `Err(TargetRefused)`, so the cases run natively on Linux.

use std::path::Path;

use pigeon_platform::target_gate::TargetRefused;

use pigeon_test_support::files;

use super::{FirstRunChoice, check_first_run_after};
use crate::{error::KeyProtectionError, test_support::TestPorts};

/// A directory that already holds a key file and a database file, both
/// unreadable as a profile: any look at them answers something other than the
/// target refusal.
fn directory_with_a_planted_profile() -> (tempfile::TempDir, std::path::PathBuf) {
    let directory = tempfile::tempdir().expect("tempdir");
    let database = directory.path().join("profile.db");
    files::write(&database, b"not a database").expect("database file");
    files::write(
        directory.path().join("profile.db.rootkey"),
        b"not a key file",
    )
    .expect("key file");
    (directory, database)
}

fn check_with(
    clearance: Result<pigeon_platform::target_gate::ClearedTarget, TargetRefused>,
    database: &Path,
    password: &[u8],
) -> Result<(), KeyProtectionError> {
    let ports = TestPorts::default();
    check_first_run_after(
        clearance,
        database,
        password,
        &ports.ports(),
        FirstRunChoice::FollowSelection,
    )
}

#[test]
fn a_refused_target_reads_no_key_file_and_answers_the_refusal() {
    let (_directory, database) = directory_with_a_planted_profile();

    let refused = check_with(
        Err(TargetRefused),
        &database,
        b"a good password for a profile",
    );

    assert!(
        matches!(
            refused,
            Err(KeyProtectionError::TargetRefused(TargetRefused))
        ),
        "{refused:?}"
    );
}

/// A password that is not UTF-8 would be `PasswordEncoding`: the refusal comes
/// before the password is read.
#[test]
fn a_refused_target_is_refused_before_the_password_is_read() {
    let directory = tempfile::tempdir().expect("tempdir");

    let refused = check_with(
        Err(TargetRefused),
        &directory.path().join("profile.db"),
        b"\xff\xfe",
    );

    assert!(
        matches!(
            refused,
            Err(KeyProtectionError::TargetRefused(TargetRefused))
        ),
        "{refused:?}"
    );
}

/// The clearance of this build checks as before the refusal existed: a database
/// file with no key file is an existing profile (checked before the credential
/// store is asked). No platform `cfg` here: the sdk tests run on Linux, the one
/// admitted target.
#[test]
fn a_cleared_target_still_refuses_an_existing_database() {
    let directory = tempfile::tempdir().expect("tempdir");
    let database = directory.path().join("profile.db");
    files::write(&database, b"not a database").expect("database file");

    let checked = check_with(
        pigeon_platform::target_gate::clear_this_build(),
        &database,
        b"a good password for a profile",
    );

    assert!(
        matches!(checked, Err(KeyProtectionError::AlreadyExists)),
        "{checked:?}"
    );
}
