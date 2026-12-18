// SPDX-License-Identifier: AGPL-3.0-only
//! The store creates the staging database.

use super::support::{database_key, directory_listing, files_left, locator_path, sibling, symlink};
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::key_files::permission_bits;
use pigeon_platform::keystore::{KeyLocator, PreparedLocator};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::database::Database;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{KeyFiles, PlatformFiles};
use std::path::PathBuf;

/// The name of the staging database is the name of the database and
/// `.creating`, the file the removal and the rename of the store name too.
#[test]
fn the_staging_name_is_the_database_name_and_creating() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let mut lock = ProfileLock::acquire(&database).unwrap();

    let staging = KeyFiles::new(&database, &PlatformFiles)
        .unwrap()
        .create_staging_database(&mut lock, &database_key())
        .unwrap();
    drop(staging);

    assert_eq!(files_left(&database), [".creating", ".lock"]);
}

/// The lock of another database is refused before any file operation: nothing
/// is created, in the directory of either database.
#[test]
fn creating_the_staging_database_with_the_lock_of_another_database_creates_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let two = directory.path().join("two.db");
    let mut lock_of_one = ProfileLock::acquire(&directory.path().join("one.db")).unwrap();
    let before = directory_listing(directory.path());

    let refused = KeyFiles::new(&two, &PlatformFiles)
        .unwrap()
        .create_staging_database(&mut lock_of_one, &database_key());

    assert_eq!(
        refused.err(),
        Some(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(directory_listing(directory.path()), before);
}

/// The staging database of a T1 creation is built under the lock its recorded
/// attempt holds; an attempt under the
/// lock of another database creates nothing.
#[test]
fn the_staging_database_of_an_attempt_is_built_under_the_lock_it_holds() {
    let directory = tempfile::tempdir().unwrap();
    let one = directory.path().join("one.db");
    let mut lock_of_one = ProfileLock::acquire(&one).unwrap();
    let files_of_one = KeyFiles::new(&one, &PlatformFiles).unwrap();
    let mut attempt = files_of_one
        .record_attempt(
            &mut lock_of_one,
            PreparedLocator::for_tests(KeyLocator::new(vec![1; 24])),
            &KeyProtectionCharter::mint(),
        )
        .unwrap();
    let before = directory_listing(directory.path());

    let refused = KeyFiles::new(&directory.path().join("two.db"), &PlatformFiles)
        .unwrap()
        .create_staging_database_for_attempt(
            &mut attempt,
            &database_key(),
            &KeyProtectionCharter::mint(),
        );
    assert_eq!(
        refused.err(),
        Some(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(directory_listing(directory.path()), before);

    let staging = files_of_one
        .create_staging_database_for_attempt(
            &mut attempt,
            &database_key(),
            &KeyProtectionCharter::mint(),
        )
        .unwrap();
    drop(staging);
    drop(attempt);

    let mut creating = one.into_os_string();
    creating.push(".creating");
    assert!(PathBuf::from(creating).exists());
}

/// Every spelling of the database through a linked directory ends at the
/// canonical database: the staging file is in the real directory, owner-only
/// on unix, and the link holds no file of its own.
#[test]
fn the_staging_database_is_created_at_the_staging_sibling_of_the_canonical_database() {
    let directory = tempfile::tempdir().unwrap();
    let real = directory.path().join("real");
    pigeon_test_support::files::create_dir(&real).unwrap();
    let link = directory.path().join("link");
    if !symlink("real", &link) {
        // No links on this platform: nothing to spell twice.
        return;
    }
    let spelled = link.join("profile.db");
    let mut lock = ProfileLock::acquire(&spelled).unwrap();

    let staging = KeyFiles::new(&spelled, &PlatformFiles)
        .unwrap()
        .create_staging_database(&mut lock, &database_key())
        .unwrap();
    drop(staging);

    let canonical = real.canonicalize().unwrap().join("profile.db");
    let created = sibling(&canonical, ".creating");
    assert!(created.is_file(), "{created:?}");
    assert_eq!(
        directory_listing(&real),
        ["profile.db.creating", "profile.db.lock"]
    );
    if let Ok(bits) = permission_bits(&created) {
        assert_eq!(bits & 0o077, 0, "owner-only, got {bits:o}");
    }
}

/// A staging file an earlier attempt left is never reused: the creation fails
/// with the bytes unchanged, and succeeds once `remove_staging` ran.
#[test]
fn a_stale_staging_database_is_refused_until_it_is_removed() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let mut lock = ProfileLock::acquire(&database).unwrap();
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    pigeon_test_support::files::write(sibling(&database, ".creating"), b"a half-written database")
        .unwrap();

    let refused = files.create_staging_database(&mut lock, &database_key());

    assert_eq!(refused.err(), Some(StoreError::StorageMissingOrPresent));
    assert_eq!(
        std::fs::read(sibling(&database, ".creating")).unwrap(),
        b"a half-written database"
    );
    files.remove_staging(&mut lock).unwrap();
    assert!(
        files
            .create_staging_database(&mut lock, &database_key())
            .is_ok()
    );
}

/// A directory at the staging name is an error, and it stays with what it holds.
#[test]
fn a_directory_at_the_staging_name_is_an_error_and_stays() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let mut lock = ProfileLock::acquire(&database).unwrap();
    let staging_name = sibling(&database, ".creating");
    pigeon_test_support::files::create_dir(&staging_name).unwrap();
    pigeon_test_support::files::write(staging_name.join("inside"), b"x").unwrap();

    let refused = KeyFiles::new(&database, &PlatformFiles)
        .unwrap()
        .create_staging_database(&mut lock, &database_key());

    assert!(refused.is_err());
    assert!(staging_name.is_dir());
    assert_eq!(std::fs::read(staging_name.join("inside")).unwrap(), b"x");
}

/// The database created is the file `promote_staging` renames: a record put
/// into it reads back at the database path, and no `.creating` is left.
#[test]
fn the_staging_database_created_is_the_file_promote_renames() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let mut lock = ProfileLock::acquire(&database).unwrap();
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    let staging = files
        .create_staging_database(&mut lock, &database_key())
        .unwrap();
    staging.put("promoted.record", b"staged").unwrap();
    drop(staging);

    files.promote_staging(&mut lock).unwrap();

    let opened = Database::open(&database, &database_key()).unwrap();
    assert_eq!(
        opened
            .get("promoted.record")
            .unwrap()
            .as_deref()
            .map(Vec::as_slice),
        Some(b"staged".as_slice())
    );
    assert_eq!(files_left(&database), ["", ".lock"]);
}

/// The creation touches the staging name and nothing else of the profile: the
/// locators an earlier attempt left and the database path stay as they were.
/// It comes before the key file of its creation, so no key file is there (a
/// staging database is never created beside one,
/// `key_files::incomplete_creation`).
#[test]
fn creating_the_staging_database_touches_no_other_file_of_the_profile() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    pigeon_test_support::files::write(locator_path(&database, 0x01), b"a hardware locator")
        .unwrap();
    pigeon_test_support::files::write(locator_path(&database, 0x10), b"a T1 locator").unwrap();
    let hardware_bytes = std::fs::read(locator_path(&database, 0x01)).unwrap();
    let locator_bytes = std::fs::read(locator_path(&database, 0x10)).unwrap();
    let mut lock = ProfileLock::acquire(&database).unwrap();

    let staging = KeyFiles::new(&database, &PlatformFiles)
        .unwrap()
        .create_staging_database(&mut lock, &database_key())
        .unwrap();
    drop(staging);

    assert_eq!(
        std::fs::read(locator_path(&database, 0x01)).unwrap(),
        hardware_bytes
    );
    assert_eq!(
        std::fs::read(locator_path(&database, 0x10)).unwrap(),
        locator_bytes
    );
    assert!(!database.exists(), "no database file at the database path");
    assert_eq!(
        files_left(&database),
        [".creating", ".locator-01", ".locator-10", ".lock"]
    );
}
