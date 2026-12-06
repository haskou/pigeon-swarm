// SPDX-License-Identifier: AGPL-3.0-only
//! `Profile::exists_in` answers from the key file alone: no password, no lock,
//! no file written. Real profiles and real files in a temporary directory.

use pigeon_store::error::{KeyFileError, StoreError};

use super::*;
use crate::error::StoreCause;
use crate::profile::environment::ProfileEnvironment;

fn exists(path: &Path) -> Result<bool, ProfileError> {
    Profile::exists_in(path, &ProfileEnvironment::for_open())
}

#[test]
fn a_path_without_a_key_file_has_no_profile_and_nothing_is_written() {
    let directory = tempfile::tempdir().unwrap();

    assert!(!exists(&database_path(&directory)).unwrap());

    assert!(
        std::fs::read_dir(directory.path())
            .unwrap()
            .next()
            .is_none(),
        "the probe leaves the directory empty: no lock file, no key file"
    );
}

#[test]
fn a_made_profile_exists_and_the_probe_changes_no_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    drop(Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap());
    let key_file = std::fs::read(directory.path().join("profile.db.rootkey")).unwrap();
    let names = file_names(directory.path());

    assert!(exists(&path).unwrap());

    assert_eq!(file_names(directory.path()), names);
    assert_eq!(
        std::fs::read(directory.path().join("profile.db.rootkey")).unwrap(),
        key_file
    );
}

#[test]
fn a_database_file_without_its_key_file_is_no_profile() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    test_files::write(&path, b"not a database").unwrap();

    assert!(!exists(&path).unwrap());
}

#[test]
fn a_key_file_that_is_not_one_is_refused_and_not_called_missing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    test_files::write(directory.path().join("profile.db.rootkey"), b"x").unwrap();

    let error = exists(&path).unwrap_err();

    assert!(
        matches!(
            error,
            ProfileError::Store(StoreCause(StoreError::KeyFile(
                KeyFileError::KeyFileVersionUnknown
            )))
        ),
        "{error:?}"
    );
}

#[test]
fn a_path_without_a_file_name_is_refused() {
    let error = exists(Path::new("/")).unwrap_err();

    assert!(
        matches!(
            error,
            ProfileError::Store(StoreCause(StoreError::KeyFile(KeyFileError::InvalidPath)))
        ),
        "{error:?}"
    );
}
