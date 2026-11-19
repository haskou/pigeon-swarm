// SPDX-License-Identifier: AGPL-3.0-only
//! The names of the key files, the read back of a profile and the refusal of an unusable locator.

use super::support::{create, key_file, key_file_path, locator, locator_path};
use pigeon_platform::key_files::is_owner_only;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{KeyFiles, PlatformFiles};

#[test]
fn the_files_are_named_after_the_database_and_the_kind() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x01), Some(&locator(0x01))).unwrap();
    assert!(directory.path().join("profile.db.rootkey").exists());
    assert!(directory.path().join("profile.db.locator-01").exists());

    create(
        &directory.path().join("other.db"),
        &key_file(0x10),
        Some(&locator(0x10)),
    )
    .unwrap();
    assert!(directory.path().join("other.db.locator-10").exists());
}

#[test]
fn a_profile_reads_back_with_the_locator_of_its_kind_and_files_are_owner_only() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    create(&database, &key_file(0x01), Some(&locator(0x01))).unwrap();
    let (read, found) = files.read_for_unlock().unwrap();
    assert!(read == key_file(0x01));
    assert_eq!(found, Some(locator(0x01)));
    assert!(is_owner_only(&key_file_path(&database)).unwrap());
    assert!(is_owner_only(&locator_path(&database, 0x01)).unwrap());
    assert_eq!(
        create(&database, &key_file(0x01), Some(&locator(0x01))),
        Err(StoreError::KeyFile(KeyFileError::AlreadyExists))
    );
}

#[test]
fn a_password_only_profile_has_no_locator() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    assert_eq!(
        create(&database, &key_file(0x20), Some(&locator(0x10))),
        Err(StoreError::KeyFile(KeyFileError::KindMismatch))
    );
    create(&database, &key_file(0x20), None).unwrap();
    let (_, found) = files.read_for_unlock().unwrap();
    assert_eq!(found, None);
    assert_eq!(files.read_for_unlock().map(|_| ()), Ok(()));
}

#[test]
fn no_key_file_is_no_profile() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    assert_eq!(
        files.read_for_unlock().err(),
        Some(StoreError::KeyFile(KeyFileError::NoProfile))
    );
}

/// ADR 0008 section 2.10: a missing, oversized, truncated, unknown-version or
/// wrong-kind locator is key loss, and the reader deletes nothing.
#[test]
fn an_unusable_locator_is_key_loss_and_nothing_is_deleted() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    let path = locator_path(&database, 0x10);
    let mut oversized = vec![1, 0x10];
    oversized.resize(4097, 0);
    for content in [
        Vec::new(),
        vec![1],
        vec![2, 0x10, 9],
        vec![1, 0x01, 9],
        oversized,
    ] {
        std::fs::write(&path, &content).unwrap();
        assert_eq!(
            files.read_for_unlock().err(),
            Some(StoreError::KeyFile(KeyFileError::LocatorUnusable)),
            "{:?}",
            &content[..content.len().min(3)]
        );
        assert!(
            path.exists() && key_file_path(&database).exists(),
            "nothing deleted"
        );
    }
    std::fs::remove_file(&path).unwrap();
    assert_eq!(
        files.read_for_unlock().err(),
        Some(StoreError::KeyFile(KeyFileError::LocatorUnusable))
    );
    // A locator of another kind does not stand in for the missing one.
    std::fs::write(locator_path(&database, 0x01), [1, 0x01, 7]).unwrap();
    assert_eq!(
        files.read_for_unlock().err(),
        Some(StoreError::KeyFile(KeyFileError::LocatorUnusable))
    );
}
