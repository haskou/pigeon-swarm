// SPDX-License-Identifier: AGPL-3.0-only
//! The creation of the key files: refusals and the locator a crashed creation leaves.

use super::support::{create, key_file, key_file_path, listed_names, locator, locator_path};
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{KEY_FILE_MAX_LEN, KeyFiles, Locator, PlatformFiles};
use std::path::Path;

#[test]
fn a_database_path_without_a_file_name_is_refused() {
    for path in ["..", "/"] {
        assert_eq!(
            KeyFiles::new(Path::new(path), &PlatformFiles)
                .err()
                .map(|_| ()),
            Some(())
        );
    }
    assert!(matches!(
        KeyFiles::new(Path::new(".."), &PlatformFiles),
        Err(StoreError::KeyFile(KeyFileError::InvalidPath))
    ));
}

#[test]
fn creating_over_an_existing_key_file_is_refused_and_changes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x20), None).unwrap();
    let before = std::fs::read(key_file_path(&database)).unwrap();
    assert_eq!(
        create(&database, &key_file(0x20), None),
        Err(StoreError::KeyFile(KeyFileError::AlreadyExists))
    );
    assert_eq!(std::fs::read(key_file_path(&database)).unwrap(), before);
}

/// Review SL-R-PS021 r3 (MEDIUM): creating again over an existing T0/T1
/// profile of the same kind fails before any write, so the live locator, the
/// only way back to the hardware key, keeps its bytes.
#[test]
fn creating_again_never_touches_the_live_locator() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x01), Some(&locator(0x01))).unwrap();
    let locator_before = std::fs::read(locator_path(&database, 0x01)).unwrap();
    let key_file_before = std::fs::read(key_file_path(&database)).unwrap();

    let other_payload = Locator::new(0x01, vec![0x77; 100]).unwrap();
    assert_eq!(
        create(&database, &key_file(0x01), Some(&other_payload)),
        Err(StoreError::KeyFile(KeyFileError::AlreadyExists))
    );
    assert_eq!(
        std::fs::read(locator_path(&database, 0x01)).unwrap(),
        locator_before
    );
    assert_eq!(
        std::fs::read(key_file_path(&database)).unwrap(),
        key_file_before
    );
}

/// A key file one byte above `KEY_FILE_MAX_LEN` (refused by the bounded read)
/// also counts as an existing profile: the live locator keeps its bytes.
#[test]
fn creating_beside_an_oversized_key_file_never_touches_the_live_locator() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x01), Some(&locator(0x01))).unwrap();
    let locator_before = std::fs::read(locator_path(&database, 0x01)).unwrap();
    crate::test_files::write(key_file_path(&database), vec![0; KEY_FILE_MAX_LEN + 1]).unwrap();
    let other_payload = Locator::new(0x01, vec![0x77; 100]).unwrap();
    assert_eq!(
        create(&database, &key_file(0x01), Some(&other_payload)),
        Err(StoreError::KeyFile(KeyFileError::AlreadyExists))
    );
    assert_eq!(
        std::fs::read(locator_path(&database, 0x01)).unwrap(),
        locator_before
    );
}

/// A locator left by a creation that crashed before its key file is replaced
/// by the next creation (no key file names it); its name is listed first, so its
/// item is not lost (card PS-963, holder SL-HOLD-PS963-r2 8/7 item 2).
#[test]
fn a_crashed_creation_leaves_a_locator_that_the_next_creation_replaces() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    crate::test_files::write(locator_path(&database, 0x10), [1, 0x10, 1, 2, 3]).unwrap();
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    assert_eq!(files.read_for_unlock().unwrap().1, Some(locator(0x10)));
    assert_eq!(listed_names(&database), [vec![1, 2, 3]]);
}
