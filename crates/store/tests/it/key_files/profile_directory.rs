// SPDX-License-Identifier: AGPL-3.0-only
//! The check of the profile directory that is asked before a file of the
//! profile is read without the lock (a first run, the question whether a
//! profile is there): the rules of the lock, on a read only.

use pigeon_platform::data_dir::set_permission_bits;
use pigeon_store::error::StoreError;
use pigeon_store::key_files::{KeyFiles, PlatformFiles};
use std::io;

/// ADR 0008 section 2.10: the user's own directory passes (the control); the
/// same directory once others may write in it is refused, so another user
/// cannot plant the file the read would take for the profile's own.
#[test]
fn a_directory_others_may_write_fails_the_check() {
    let directory = tempfile::tempdir().unwrap();
    let files = KeyFiles::new(&directory.path().join("profile.db"), &PlatformFiles).unwrap();
    assert_eq!(
        files.check_profile_directory(),
        Ok(()),
        "control: the directory as made"
    );
    if !set_permission_bits(directory.path(), 0o777).unwrap() {
        // No permission bits to widen here: the platform judges the directory itself.
        return;
    }

    let refused = files.check_profile_directory();

    set_permission_bits(directory.path(), 0o700).unwrap();
    assert_eq!(
        refused,
        Err(StoreError::Io(io::ErrorKind::PermissionDenied))
    );
}
