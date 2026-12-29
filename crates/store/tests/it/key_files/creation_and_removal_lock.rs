// SPDX-License-Identifier: AGPL-3.0-only
//! Creation and removal take the lock of their database.

use super::support::{
    Keychain, RecordingRemovals, SecondOpener, create, directory_listing, files_left, key_file,
    key_file_path, listed_names, locator, locator_path, sibling, symlink,
};
use crate::file_doubles::CountingFiles;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::profile_lock::{LockError, ProfileLock};
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{FileSystem, KeyFiles, PlatformFiles, ProfileRemoved};
use std::cell::RefCell;
use std::io;
use std::path::Path;

/// The creation of the key files takes the lock of its
/// database too, and the lock of another one is refused before the key file is
/// even read.
#[test]
fn a_creation_with_the_lock_of_another_database_is_refused_before_any_file_operation() {
    let directory = tempfile::tempdir().unwrap();
    let mut lock_of_one = ProfileLock::acquire(&directory.path().join("one.db")).unwrap();
    let two = directory.path().join("two.db");
    let counting = CountingFiles::default();

    assert_eq!(
        KeyFiles::new(&two, &counting).unwrap().create(
            &mut lock_of_one,
            &key_file(0x10),
            Some(&locator(0x10)),
            &KeyProtectionCharter::mint(),
        ),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(counting.calls.get(), 0, "no read, write or remove");
    assert!(!key_file_path(&two).exists());
    assert!(!locator_path(&two, 0x10).exists());
}

/// A profile of kind T1 at `database` with a database file, its three
/// `SQLite` sidecars, and a stray locator of T0 a crashed kind change left.
fn profile_with_every_file(database: &Path) {
    create(database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    pigeon_test_support::files::write(database, b"database").unwrap();
    for suffix in ["-wal", "-shm", "-journal"] {
        pigeon_test_support::files::write(sibling(database, suffix), b"sidecar").unwrap();
    }
    pigeon_test_support::files::write(locator_path(database, 0x02), [1, 0x02, 7]).unwrap();
}

/// The removal takes the database, its
/// sidecars, the key file and the locator of every kind, and leaves the lock
/// sidecar.
#[test]
fn removing_a_profile_removes_every_file_but_the_lock_sidecar() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    profile_with_every_file(&database);
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();

    assert_eq!(
        KeyFiles::new(&database, &PlatformFiles)
            .unwrap()
            .remove_profile(&mut profile_lock, &Keychain::deleting()),
        Ok(ProfileRemoved::Complete)
    );

    assert_eq!(files_left(&database), [".lock"]);
}

/// The removal with the lock of another database is refused before any file
/// operation, and every file of the profile stays.
#[test]
fn removing_a_profile_with_the_lock_of_another_database_is_refused_before_any_file_operation() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("two.db");
    profile_with_every_file(&database);
    let before = files_left(&database);
    let mut lock_of_one = ProfileLock::acquire(&directory.path().join("one.db")).unwrap();
    let counting = CountingFiles::default();

    assert_eq!(
        KeyFiles::new(&database, &counting)
            .unwrap()
            .remove_profile(&mut lock_of_one, &Keychain::never_asked()),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(counting.calls.get(), 0, "no read, write or remove");
    assert_eq!(files_left(&database), before);
}

/// Removes the profile at `database` through `files` under its lock, with a
/// source that removes its T1 item.
fn remove_through(database: &Path, files: &dyn FileSystem) -> Result<ProfileRemoved, StoreError> {
    let mut profile_lock = ProfileLock::acquire(database).unwrap();
    KeyFiles::new(database, files)
        .unwrap()
        .remove_profile(&mut profile_lock, &Keychain::deleting())
}

/// The order of the module documentation of the removal: the database files,
/// then the key file, then the locators and the mark of a question to the chip.
#[test]
fn the_database_files_go_first_then_the_key_file_then_every_locator() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    profile_with_every_file(&database);
    let recording = RecordingRemovals::failing("nothing fails");

    assert_eq!(
        remove_through(&database, &recording),
        Ok(ProfileRemoved::Complete)
    );

    assert_eq!(
        recording.removed.into_inner(),
        [
            "",
            "-wal",
            "-shm",
            "-journal",
            ".rootkey",
            ".locator-02",
            ".locator-03",
            ".locator-04",
            ".locator-05",
            ".chip-asked",
            ".locator-10",
        ]
    );
}

/// A database file that cannot be removed keeps the key
/// file (and so every locator); every other database file is still tried.
#[test]
fn a_database_file_that_cannot_be_removed_keeps_the_key_file_and_every_locator() {
    for fails in ["", "-wal", "-journal"] {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        profile_with_every_file(&database);
        let recording = RecordingRemovals::failing(fails);

        let result = remove_through(&database, &recording);

        assert_eq!(
            result,
            Err(StoreError::Io(io::ErrorKind::Other)),
            "{fails:?}"
        );
        assert_eq!(
            recording.removed.into_inner(),
            ["", "-wal", "-shm", "-journal"],
            "every database file tried, nothing else: {fails:?}"
        );
        assert!(key_file_path(&database).exists(), "{fails:?}");
        assert!(locator_path(&database, 0x10).exists(), "{fails:?}");
    }
}

/// A locator removed while its key file stays is key
/// loss for T0 and T1, so a key file that cannot be removed keeps them all.
#[test]
fn a_key_file_that_cannot_be_removed_keeps_every_locator() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    profile_with_every_file(&database);
    let recording = RecordingRemovals::failing(".rootkey");

    let result = remove_through(&database, &recording);

    assert_eq!(result, Err(StoreError::Io(io::ErrorKind::Other)));
    assert_eq!(
        recording.removed.into_inner().last().map(String::as_str),
        Some(".rootkey")
    );
    assert!(key_file_path(&database).exists());
    assert!(locator_path(&database, 0x10).exists());
    assert!(locator_path(&database, 0x02).exists());
}

/// A locator that cannot be removed does not stop the removal of the others;
/// the key file is gone, so the outcome reports the kept locator and is no
/// error.
#[test]
fn a_locator_that_cannot_be_removed_does_not_keep_the_others() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    profile_with_every_file(&database);
    let recording = RecordingRemovals::failing(".locator-02");

    let result = remove_through(&database, &recording);

    assert_eq!(result, Ok(ProfileRemoved::LocatorKept));
    assert!(!key_file_path(&database).exists());
    assert!(!locator_path(&database, 0x10).exists());
    assert!(locator_path(&database, 0x02).exists());
}

/// While a profile is removed, no second lock of its
/// database can be taken, so no other process opens or creates the profile
/// between two removals. The double tries at every read and every removal: the
/// reads of the T1 steps (pending list and locator `0x10` before the files; key
/// file and locator `0x10` at the listing, whose writer reads the list itself;
/// list and key file at the clean-up) and the eleven removals.
#[test]
fn no_second_lock_of_the_database_can_be_taken_while_a_profile_is_removed() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    profile_with_every_file(&database);
    let second_opener = SecondOpener {
        database: database.clone(),
        refused_while_running: RefCell::new(Vec::new()),
    };

    assert_eq!(
        remove_through(&database, &second_opener),
        Ok(ProfileRemoved::Complete)
    );

    let attempts = second_opener.refused_while_running.into_inner();
    assert_eq!(
        attempts.len(),
        17,
        "eleven removals and six reads, one attempt each"
    );
    assert!(attempts.iter().all(|refused| *refused), "{attempts:?}");
}

/// The key files are named after the canonical path
/// of the database, the base of the lock. Created through a symlinked file,
/// they are the files of its target, and both spellings read them.
#[test]
fn both_spellings_of_a_symlinked_database_name_one_key_file() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let link = directory.path().join("link.db");
    pigeon_test_support::files::write(&database, b"database").unwrap();
    if !symlink("profile.db", &link) {
        // No links on this platform: one spelling only.
        return;
    }

    create(&link, &key_file(0x10), Some(&locator(0x10))).unwrap();

    assert!(key_file_path(&database).exists());
    assert!(locator_path(&database, 0x10).exists());
    assert!(
        !key_file_path(&link).exists(),
        "no key file named after the link"
    );
    for spelling in [&database, &link] {
        let (read, found) = KeyFiles::new(spelling, &PlatformFiles)
            .unwrap()
            .read_for_unlock()
            .unwrap();
        assert_eq!(read.factor_kind(), 0x10);
        assert_eq!(found, Some(locator(0x10)));
    }
    assert_eq!(
        create(&database, &key_file(0x10), Some(&locator(0x10))),
        Err(StoreError::KeyFile(KeyFileError::AlreadyExists)),
        "the other spelling sees the profile"
    );
}

/// The removal through the link removes the files of the target and leaves the
/// link itself (a dangling link afterwards, which no lock or key file accepts).
#[test]
fn a_removal_through_a_symlinked_database_removes_the_files_of_its_target() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let link = directory.path().join("link.db");
    profile_with_every_file(&database);
    if !symlink("profile.db", &link) {
        return;
    }

    assert_eq!(
        remove_through(&link, &PlatformFiles),
        Ok(ProfileRemoved::Complete)
    );

    assert_eq!(files_left(&database), [".lock"]);
    assert!(matches!(
        KeyFiles::new(&link, &PlatformFiles),
        Err(StoreError::KeyFile(KeyFileError::InvalidPath))
    ));
}

/// A dangling symlink is refused: naming the key files after the link would
/// strand them once the database lands on the target.
#[test]
fn a_dangling_symlink_is_an_invalid_database_path() {
    let directory = tempfile::tempdir().unwrap();
    let link = directory.path().join("link.db");
    if !symlink("profile.db", &link) {
        return;
    }

    assert!(matches!(
        KeyFiles::new(&link, &PlatformFiles),
        Err(StoreError::KeyFile(KeyFileError::InvalidPath))
    ));
}

/// The cleanup of a creation that did not finish removes its key file and its
/// locators only while no database file is there, the staging
/// database of the creation beside them both times.
#[test]
fn an_incomplete_creation_is_removed_only_while_no_database_file_is_there() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    pigeon_test_support::files::write(sibling(&database, ".creating"), b"a half-written database")
        .unwrap();
    pigeon_test_support::files::write(&database, b"database").unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();

    assert_eq!(
        files.clear_incomplete_creation(&mut profile_lock),
        Err(StoreError::StorageMissingOrPresent)
    );
    assert!(key_file_path(&database).exists());
    assert!(locator_path(&database, 0x10).exists());
    assert!(sibling(&database, ".creating").exists());

    pigeon_test_support::files::remove_file(&database).unwrap();
    files.clear_incomplete_creation(&mut profile_lock).unwrap();
    // The name of the T1 locator is listed before its file goes.
    assert_eq!(files_left(&database), [".lock", ".t1-attempts"]);
    assert_eq!(listed_names(&database), [vec![0x10; 284]]);
}

/// The same cleanup with the lock of another database touches nothing.
#[test]
fn an_incomplete_creation_with_the_lock_of_another_database_is_refused_before_any_file_operation() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("two.db");
    create(&database, &key_file(0x20), None).unwrap();
    pigeon_test_support::files::write(sibling(&database, ".creating"), b"a half-written database")
        .unwrap();
    let mut lock_of_one = ProfileLock::acquire(&directory.path().join("one.db")).unwrap();
    let counting = CountingFiles::default();

    assert_eq!(
        KeyFiles::new(&database, &counting)
            .unwrap()
            .clear_incomplete_creation(&mut lock_of_one),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(counting.calls.get(), 0);
    assert!(key_file_path(&database).exists());
    assert!(sibling(&database, ".creating").exists());
}

/// A directory at the database path is no database (an activation whose rename
/// onto it failed): the key file of the creation that did not finish goes with
/// the staging database beside it.
#[test]
fn an_incomplete_creation_beside_a_directory_of_the_database_name_is_removed() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x20), None).unwrap();
    pigeon_test_support::files::write(sibling(&database, ".creating"), b"a half-written database")
        .unwrap();
    pigeon_test_support::files::create_dir(&database).unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();

    KeyFiles::new(&database, &PlatformFiles)
        .unwrap()
        .clear_incomplete_creation(&mut profile_lock)
        .unwrap();

    assert!(!key_file_path(&database).exists());
    assert!(!sibling(&database, ".creating").exists());
    assert!(database.is_dir(), "the directory is not touched");
}

/// A database path named like a file beside another
/// profile (its key file, its lock sidecar, a locator, an `SQLite` sidecar) is
/// an invalid path before any file operation, and its lock cannot be taken
/// either, so no removal or creation can reach the files of the other
/// profile; every one of them stays.
#[test]
fn a_database_named_like_a_file_beside_another_profile_is_an_invalid_path() {
    let directory = tempfile::tempdir().unwrap();
    let victim = directory.path().join("profile.db");
    profile_with_every_file(&victim);
    let before = directory_listing(directory.path());

    for spelled in [
        sibling(&victim, ".rootkey"),
        sibling(&victim, ".Lock"),
        sibling(&victim, ".locator-10"),
        sibling(&victim, "-WAL"),
        directory.path().join("x-wal"),
    ] {
        let counting = CountingFiles::default();

        assert!(
            matches!(
                KeyFiles::new(&spelled, &counting),
                Err(StoreError::KeyFile(KeyFileError::InvalidPath))
            ),
            "{spelled:?}"
        );
        assert!(
            matches!(ProfileLock::acquire(&spelled), Err(LockError::Io(_))),
            "{spelled:?}"
        );
        assert_eq!(counting.calls.get(), 0, "{spelled:?}");
    }
    assert_eq!(directory_listing(directory.path()), before);
}

/// Beside a profile `foo`, no profile
/// `foo-wal` can be made, whose removal would remove a file of `foo` under a
/// lock that is not the lock of `foo`.
#[test]
fn no_profile_can_be_named_like_the_sidecar_of_another_in_its_directory() {
    let directory = tempfile::tempdir().unwrap();
    let foo = directory.path().join("foo");
    profile_with_every_file(&foo);
    let foo_wal = directory.path().join("foo-wal");
    let before = directory_listing(directory.path());

    assert!(matches!(
        KeyFiles::new(&foo_wal, &PlatformFiles),
        Err(StoreError::KeyFile(KeyFileError::InvalidPath))
    ));
    assert!(ProfileLock::acquire(&foo_wal).is_err());
    assert_eq!(directory_listing(directory.path()), before);
}
