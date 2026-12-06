// SPDX-License-Identifier: AGPL-3.0-only
//! The data directory off Linux: [`prepare`] and [`check`] refuse with
//! [`DataDirError::Unsupported`] and touch nothing, so a node never starts
//! where the permission check does not run (spec section 4.1). The refusal is
//! the body of every target but Linux and asks the target gate nothing: today
//! the gate stops a node on those targets first, and this refusal holds
//! whatever the gate admits.

// The refusal is the body of every target but Linux; `#![cfg]` here, not on the
// declaration, because clippy's `allow-unwrap-in-tests` knows `#[cfg(test)]` only.
#![cfg(not(target_os = "linux"))]

use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
};

use crate::test_files;

use super::{DataDirError, check, prepare};

/// The names in `directory`, sorted.
fn names_in(directory: &Path) -> Vec<OsString> {
    let mut names: Vec<OsString> = fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    names
}

/// Whether `answer` is the refusal of this target for `path`, with the path
/// as the operator wrote it.
fn is_the_refusal_for<T>(answer: Result<T, DataDirError>, path: &Path) -> bool {
    matches!(answer, Err(DataDirError::Unsupported { path: named }) if named == path)
}

#[test]
fn an_existing_directory_is_refused_and_left_as_it_is() {
    let parent = tempfile::tempdir().unwrap();
    let data: PathBuf = parent.path().join("data");
    test_files::create_dir(&data).unwrap();
    test_files::write(data.join("node.db"), b"kept").unwrap();
    let modified = fs::metadata(&data).unwrap().modified().unwrap();

    assert!(is_the_refusal_for(prepare(&data), &data));
    assert!(is_the_refusal_for(check(&data), &data));

    assert_eq!(names_in(parent.path()), ["data"]);
    assert_eq!(names_in(&data), ["node.db"]);
    assert_eq!(fs::read(data.join("node.db")).unwrap(), b"kept");
    assert_eq!(fs::metadata(&data).unwrap().modified().unwrap(), modified);
}

/// On Linux `prepare` creates a missing directory; here it creates nothing.
#[test]
fn a_missing_directory_is_refused_and_not_created() {
    let parent = tempfile::tempdir().unwrap();
    let data = parent.path().join("data");

    assert!(is_the_refusal_for(prepare(&data), &data));
    assert!(is_the_refusal_for(check(&data), &data));

    assert_eq!(names_in(parent.path()), Vec::<OsString>::new());
}

/// The message names the path and says where the node runs; it promises no
/// check that this target does not make.
#[test]
fn the_refusal_names_the_path_and_linux() {
    let path = Path::new("/nonexistent/pigeon-data");

    let message = prepare(path).unwrap_err().to_string();

    assert_eq!(
        message,
        "data directory /nonexistent/pigeon-data: the permission check runs only on Linux, and the node runs only on Linux (spec section 4.1)"
    );
}
