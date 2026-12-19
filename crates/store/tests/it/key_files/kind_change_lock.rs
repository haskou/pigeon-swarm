// SPDX-License-Identifier: AGPL-3.0-only
//! A kind change or a re-wrap takes the lock of its database.

use super::support::{
    Keychain, SecondOpener, create, key_file, key_file_path, locator, locator_path, wrap_of_kind,
};
use crate::file_doubles::CountingFiles;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{KeyFiles, KindChanged, PlatformFiles};
use std::cell::RefCell;
use std::path::{Path, PathBuf};

/// Two profiles side by side in one directory (`one.db` of kind T1 with its
/// locator, `two.db` likewise), each with the bytes of its files.
fn two_profiles_of_kind_t1(directory: &Path) -> [(PathBuf, Vec<Vec<u8>>); 2] {
    ["one.db", "two.db"].map(|name| {
        let database = directory.join(name);
        create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
        let bytes = files_of(&database);
        (database, bytes)
    })
}

/// The bytes of the key file and of every locator a profile could have.
fn files_of(database: &Path) -> Vec<Vec<u8>> {
    let mut paths = vec![key_file_path(database)];
    paths.extend([0x01, 0x02, 0x03, 0x04, 0x10].map(|kind| locator_path(database, kind)));
    paths
        .iter()
        .map(|path| std::fs::read(path).unwrap_or_default())
        .collect()
}

/// The lock of profile A does not let a kind change
/// of profile B through. The refusal comes before the key file is read, so
/// not one file operation happens and B's files stay byte for byte.
#[test]
fn a_kind_change_with_the_lock_of_another_database_is_refused_before_any_file_operation() {
    let directory = tempfile::tempdir().unwrap();
    let [(one, _), (two, two_before)] = two_profiles_of_kind_t1(directory.path());
    let mut lock_of_one = ProfileLock::acquire(&one).unwrap();
    let counting = CountingFiles::default();
    let files_of_two = KeyFiles::new(&two, &counting).unwrap();

    assert_eq!(
        files_of_two.change_kind(
            &mut lock_of_one,
            &wrap_of_kind(0x01),
            Some(&locator(0x01)),
            &Keychain::never_asked(),
            &KeyProtectionCharter::mint()
        ),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(counting.calls.get(), 0, "no read, write or remove");
    assert!(files_of(&two) == two_before, "the files of two.db stay");
}

/// A re-wrap with the lock of another database is
/// refused the same way, before any file operation.
#[test]
fn a_root_key_replacement_with_the_lock_of_another_database_is_refused_before_any_file_operation() {
    let directory = tempfile::tempdir().unwrap();
    let [(one, _), (two, two_before)] = two_profiles_of_kind_t1(directory.path());
    let mut lock_of_one = ProfileLock::acquire(&one).unwrap();
    let counting = CountingFiles::default();
    let files_of_two = KeyFiles::new(&two, &counting).unwrap();

    assert_eq!(
        files_of_two.replace_root_key(
            &mut lock_of_one,
            &wrap_of_kind(0x10),
            &KeyProtectionCharter::mint()
        ),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(counting.calls.get(), 0, "no read, write or remove");
    assert!(files_of(&two) == two_before, "the files of two.db stay");
}

/// The lock of a database in another directory is refused too (a profile of
/// the same name elsewhere).
#[test]
fn a_kind_change_with_the_lock_of_a_same_named_database_elsewhere_is_refused() {
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    let database = second.path().join("profile.db");
    create(&database, &key_file(0x20), None).unwrap();
    let mut lock_elsewhere = ProfileLock::acquire(&first.path().join("profile.db")).unwrap();
    let counting = CountingFiles::default();

    assert_eq!(
        KeyFiles::new(&database, &counting).unwrap().change_kind(
            &mut lock_elsewhere,
            &wrap_of_kind(0x10),
            Some(&locator(0x10)),
            &Keychain::never_asked(),
            &KeyProtectionCharter::mint(),
        ),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(counting.calls.get(), 0);
}

/// The race it closes
/// is a re-wrap that read kind K, then a kind change from K that removed the
/// locator of K, then the re-wrap writing a key file of kind K again, which no
/// locator opens. Both calls now need the one lock of the database: while the
/// re-wrap runs (from its read to its write), no second handle of this or
/// another process can take that lock, and a lock of another database is
/// refused (tests above), so no kind change can run in between.
#[test]
fn no_second_lock_of_the_database_can_be_taken_while_a_root_key_replacement_runs() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let second_opener = SecondOpener {
        database: database.clone(),
        refused_while_running: RefCell::new(Vec::new()),
    };

    KeyFiles::new(&database, &second_opener)
        .unwrap()
        .replace_root_key(
            &mut profile_lock,
            &wrap_of_kind(0x10),
            &KeyProtectionCharter::mint(),
        )
        .unwrap();

    let attempts = second_opener.refused_while_running.into_inner();
    assert!(!attempts.is_empty(), "the re-wrap read its key file");
    assert!(attempts.iter().all(|refused| *refused), "{attempts:?}");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    let (read, found) = files.read_for_unlock().unwrap();
    assert_eq!(read.factor_kind(), 0x10);
    assert_eq!(found, Some(locator(0x10)), "the kind keeps its locator");
}

/// The same for a kind change: while it runs, no second lock of its database
/// exists, so no re-wrap or locator removal can run in between.
#[test]
fn no_second_lock_of_the_database_can_be_taken_while_a_kind_change_runs() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let second_opener = SecondOpener {
        database: database.clone(),
        refused_while_running: RefCell::new(Vec::new()),
    };

    let source = Keychain::deleting();
    assert_eq!(
        KeyFiles::new(&database, &second_opener)
            .unwrap()
            .change_kind(
                &mut profile_lock,
                &wrap_of_kind(0x01),
                Some(&locator(0x01)),
                &source,
                &KeyProtectionCharter::mint()
            ),
        Ok(KindChanged::Complete)
    );
    assert_eq!(source.removals(), 1, "the old item goes");

    let attempts = second_opener.refused_while_running.into_inner();
    assert!(!attempts.is_empty(), "the kind change read its key file");
    assert!(attempts.iter().all(|refused| *refused), "{attempts:?}");
}
