// SPDX-License-Identifier: AGPL-3.0-only
//! The target refusal at the one lock-free read of a profile
//! ([`Profile::check_new`](crate::Profile::check_new) and its two forms; card
//! PS-1469, holder note SL-HOLD-M15-UNIX choke point C3): a refused target
//! gets [`ProfileError::TargetRefused`] before the password is read, before
//! the key file or the database is looked at and before the credential store
//! is asked.
//!
//! Driven through the seam `check_first_run_after`, which takes the clearance
//! `check_first_run` reads from `pigeon_platform::target_gate::clear_this_build`;
//! a refused clearance is the unit value `Err(TargetRefused)`, so the cases run
//! natively on Linux.

use std::path::Path;

use pigeon_platform::target_gate::TargetRefused;

use super::{FirstRunChoice, ProfileError, check_first_run_after};
use crate::profile::environment::DraftEnvironment;
use crate::test_files;

/// A directory that already holds a key file and a database file, both
/// unreadable as a profile: any look at them answers something other than the
/// target refusal.
fn directory_with_a_planted_profile() -> (tempfile::TempDir, std::path::PathBuf) {
    let directory = tempfile::tempdir().expect("tempdir");
    let database = directory.path().join("profile.db");
    test_files::write(&database, b"not a database").expect("database file");
    test_files::write(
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
) -> Result<(), ProfileError> {
    let environment = DraftEnvironment::for_open();
    check_first_run_after(
        clearance,
        database,
        password,
        environment.environment(),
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
        matches!(refused, Err(ProfileError::TargetRefused(TargetRefused))),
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
        matches!(refused, Err(ProfileError::TargetRefused(TargetRefused))),
        "{refused:?}"
    );
}

/// The clearance of this build checks as before the refusal existed: a
/// database file with no key file is an existing profile (the check returns
/// before it asks the credential store, so the case does not depend on the
/// host having one). No platform `cfg` here (only `pigeon-platform` has one):
/// the sdk tests run on Linux, the one admitted target, like every test of
/// this crate that opens a profile.
#[test]
fn a_cleared_target_still_refuses_an_existing_database() {
    let directory = tempfile::tempdir().expect("tempdir");
    let database = directory.path().join("profile.db");
    test_files::write(&database, b"not a database").expect("database file");

    let checked = check_with(
        pigeon_platform::target_gate::clear_this_build(),
        &database,
        b"a good password for a profile",
    );

    assert!(
        matches!(checked, Err(ProfileError::AlreadyExists)),
        "{checked:?}"
    );
}

/// The profile refusal prints the line of the target refusal: no path.
#[test]
fn the_profile_refusal_prints_the_line_of_the_target_refusal() {
    assert_eq!(
        ProfileError::TargetRefused(TargetRefused).to_string(),
        TargetRefused.to_string()
    );
}
