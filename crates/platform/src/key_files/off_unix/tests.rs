// SPDX-License-Identifier: AGPL-3.0-only
//! The off-unix answers of the owner-only checks, the owner-only restrictions
//! and the directory barrier: every one is `io::ErrorKind::Unsupported`, never `true`
//! and never `Ok(())`, and none touches the file system.
//!
//! The module is compiled under `cfg(any(test, not(unix)))`, so these bodies
//! run natively on Linux.

use std::fs::OpenOptions;
use std::io::{self, Write as _};
use std::path::Path;

use super::{
    create_exclusive, metadata_is_owner_only, open_to_read, restrict, restrict_sidecar,
    sync_directory,
};
use crate::key_files::create_new_private;

fn is_unsupported<T>(result: &io::Result<T>) -> bool {
    matches!(result, Err(error) if error.kind() == io::ErrorKind::Unsupported)
}

/// A real owner-only file in `directory`, made by the product create (the
/// unix body on the test host), so the answers below are about a real file.
fn real_file(directory: &Path) -> std::path::PathBuf {
    let path = directory.join("profile.db.rootkey");
    let mut file = create_new_private(&path).expect("a real key file");
    file.write_all(b"wrapped root key").expect("bytes");
    path
}

#[test]
fn off_unix_an_exclusive_create_creates_nothing() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("profile.db.rootkey.tmp-0");

    assert!(is_unsupported(&create_exclusive(&path)));

    assert!(
        std::fs::symlink_metadata(&path).is_err(),
        "nothing is created"
    );
}

#[test]
fn off_unix_a_directory_sync_is_unsupported() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = real_file(directory.path());

    assert!(is_unsupported(&sync_directory(&path)));
}

/// The answer for a file that really is owner-only is still `Unsupported`:
/// off unix nothing proves it, so no file is reported owner-only.
#[test]
fn off_unix_no_file_is_reported_owner_only() {
    let directory = tempfile::tempdir().expect("tempdir");
    let metadata = std::fs::metadata(real_file(directory.path())).expect("metadata");

    assert!(is_unsupported(&metadata_is_owner_only(&metadata)));
}

#[test]
fn off_unix_a_restriction_to_the_owner_is_unsupported() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = real_file(directory.path());

    assert!(is_unsupported(&restrict(&path)));
}

/// The restriction of the lock sidecar, which `ProfileLock::acquire`
/// propagates: `Unsupported` before any open.
#[test]
fn off_unix_a_lock_sidecar_restriction_is_unsupported() {
    let mut options = OpenOptions::new();

    assert!(is_unsupported(&restrict_sidecar(&mut options)));
}

/// The read of a real key file opens nothing off unix: no file is read that
/// nothing judged.
#[test]
fn off_unix_a_file_of_the_profile_is_not_opened_for_reading() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = real_file(directory.path());

    assert!(is_unsupported(&open_to_read(&path)));
}
