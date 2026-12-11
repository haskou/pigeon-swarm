// SPDX-License-Identifier: AGPL-3.0-only
//! The test-only mode setter, which the integration tests of the crate cannot
//! reach (their build has no `test-support` feature): it sets exactly the mode
//! it is given, on a file and on a directory, and answers `true`.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use super::set_mode_for_a_test;

fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

#[test]
fn the_test_mode_setter_sets_exactly_the_mode_it_is_given() {
    let directory = tempfile::tempdir().expect("tempdir");
    let file = directory.path().join("profile.db.rootkey");
    pigeon_test_support::files::write(&file, b"wrap").expect("plant");
    let loose = directory.path().join("data");
    pigeon_test_support::files::create_dir(&loose).expect("plant");

    assert!(set_mode_for_a_test(&file, 0o644).expect("file"));
    assert!(set_mode_for_a_test(&loose, 0o720).expect("directory"));

    assert_eq!(mode_of(&file), 0o644);
    assert_eq!(mode_of(&loose), 0o720);
}
