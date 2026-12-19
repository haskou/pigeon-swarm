// SPDX-License-Identifier: AGPL-3.0-only
//! What proves an incomplete creation (cases R1 to R3): a key file goes only beside the staging
//! database `<db>.creating` of its own creation, so a key file with no database and no staging
//! database is the key file of a database the user moved away, and the clearing removes nothing
//! beside it. Once a clearing passed, the key file goes first and the staging database last, so
//! the marker outlives the key file; and a staging database is never created beside a key file.
//!
//! Real files under a real profile lock; the wraps of the key files are
//! structurally valid and never opened, as in the other key file tests.

use super::support::{
    RecordingRemovals, create, database_key, files_left, key_file, key_file_path, listed_names,
    locator, locator_path, sibling, symlink,
};
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::keystore::{KeyLocator, PreparedLocator};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{KEY_FILE_MAX_LEN, KeyFiles, PlatformFiles};
use std::io;
use std::path::Path;

/// The name of the pending entry of the attempt list a test plants.
const PENDING_NAME: [u8; 284] = [0x42; 284];

/// The refusal of a clearing beside a key file that has no staging database:
/// data-free, nothing removed or written. The one place this file names the new
/// error.
fn refusal_beside_a_key_file_without_its_staging_database() -> StoreError {
    StoreError::KeyFile(KeyFileError::KeyFileWithoutDatabase)
}

/// Every entry of `directory`, sorted, with the bytes of each file (`None` for
/// a directory): what "byte for byte" compares.
fn snapshot(directory: &Path) -> Vec<(String, Option<Vec<u8>>)> {
    let mut entries: Vec<(String, Option<Vec<u8>>)> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            let bytes = if entry.file_type().unwrap().is_dir() {
                None
            } else {
                Some(std::fs::read(entry.path()).unwrap())
            };
            (name, bytes)
        })
        .collect();
    entries.sort();
    entries
}

/// The files a T1 profile keeps once its database was moved away: the key
/// file, the locator of kind `0x10`, an attempt list with one pending entry (an
/// attempt that never reached its key file), and a hardware locator a crashed
/// kind change left. No database and no staging database.
fn plant_a_profile_whose_database_moved_away(database: &Path) {
    create(database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    pigeon_test_support::files::write(locator_path(database, 0x01), b"a hardware locator").unwrap();
    let mut lock = ProfileLock::acquire(database).unwrap();
    let pending = PreparedLocator::for_tests(KeyLocator::new(PENDING_NAME.to_vec()));
    let attempt = KeyFiles::new(database, &PlatformFiles)
        .unwrap()
        .record_attempt(&mut lock, pending, &KeyProtectionCharter::mint())
        .unwrap();
    drop(attempt);
    assert_eq!(listed_names(database), [PENDING_NAME.to_vec()]);
}

/// `<db>.creating` and `<db>.creating-journal`, the staging database of a
/// creation that did not finish and its journal.
fn leave_staging_files(database: &Path) {
    pigeon_test_support::files::write(sibling(database, ".creating"), b"a half-written database")
        .unwrap();
    pigeon_test_support::files::write(sibling(database, ".creating-journal"), b"its journal")
        .unwrap();
}

/// Clears what a creation left at `database` over `files`, under its lock.
fn clear_over(
    database: &Path,
    files: &dyn pigeon_store::key_files::FileSystem,
) -> Result<(), StoreError> {
    let mut lock = ProfileLock::acquire(database).unwrap();
    KeyFiles::new(database, files)
        .unwrap()
        .clear_incomplete_creation(&mut lock)
}

/// H1: the key file of a database the user moved away is never
/// taken for the leftover of a creation. "No database" alone proves nothing;
/// without its staging database the key file, every locator and the attempt
/// list stay byte for byte.
#[test]
fn clearing_beside_a_key_file_without_its_staging_database_removes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    plant_a_profile_whose_database_moved_away(&database);
    drop(ProfileLock::acquire(&database).unwrap());
    let before = snapshot(directory.path());

    let result = clear_over(&database, &PlatformFiles);

    assert_eq!(
        result,
        Err(refusal_beside_a_key_file_without_its_staging_database())
    );
    assert_eq!(snapshot(directory.path()), before);
}

/// H1, the presence half of the rule: a key file is there whatever its bytes
/// (absent only on `NotFound`), so a malformed or an oversized key file without
/// its staging database is kept too.
#[test]
fn clearing_beside_a_malformed_or_oversized_key_file_without_its_staging_database_removes_nothing()
{
    for bytes in [
        b"\x01 not a key file".to_vec(),
        vec![1; KEY_FILE_MAX_LEN + 1],
    ] {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        pigeon_test_support::files::write(key_file_path(&database), &bytes).unwrap();
        drop(ProfileLock::acquire(&database).unwrap());
        let before = snapshot(directory.path());

        let result = clear_over(&database, &PlatformFiles);

        assert_eq!(
            result,
            Err(refusal_beside_a_key_file_without_its_staging_database()),
            "{} bytes",
            bytes.len()
        );
        assert_eq!(snapshot(directory.path()), before, "{} bytes", bytes.len());
    }
}

/// H2: only a regular file at the staging name is a staging database. A
/// directory there is no marker of a creation, so the key file stays.
#[test]
fn clearing_with_a_directory_at_the_staging_name_removes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    plant_a_profile_whose_database_moved_away(&database);
    pigeon_test_support::files::create_dir(sibling(&database, ".creating")).unwrap();
    drop(ProfileLock::acquire(&database).unwrap());
    let before = snapshot(directory.path());

    let result = clear_over(&database, &PlatformFiles);

    assert_eq!(
        result,
        Err(refusal_beside_a_key_file_without_its_staging_database())
    );
    assert_eq!(snapshot(directory.path()), before);
}

/// H3: the marker is `<db>.creating` itself; its journal alone is no staging
/// database, so the key file stays.
#[test]
fn clearing_with_only_the_staging_journal_removes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    plant_a_profile_whose_database_moved_away(&database);
    pigeon_test_support::files::write(sibling(&database, ".creating-journal"), b"its journal")
        .unwrap();
    drop(ProfileLock::acquire(&database).unwrap());
    let before = snapshot(directory.path());

    let result = clear_over(&database, &PlatformFiles);

    assert_eq!(
        result,
        Err(refusal_beside_a_key_file_without_its_staging_database())
    );
    assert_eq!(snapshot(directory.path()), before);
}

/// H4: the key file goes first and the staging
/// files last, after every locator, so a clearing stopped half way never leaves
/// a key file without its marker.
#[test]
fn clearing_removes_the_key_file_before_the_staging_database() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    plant_a_profile_whose_database_moved_away(&database);
    leave_staging_files(&database);
    let recording = RecordingRemovals::failing(".no-file-has-this-suffix");

    let result = clear_over(&database, &recording);

    assert_eq!(result, Ok(()));
    let removed = recording.removed.into_inner();
    assert_eq!(removed.first().map(String::as_str), Some(".rootkey"));
    let position = |suffix: &str| removed.iter().position(|removed| removed == suffix);
    let first_staging = position(".creating")
        .into_iter()
        .chain(position(".creating-journal"))
        .min()
        .expect("the staging files were removed");
    let last_locator = removed
        .iter()
        .rposition(|removed| removed.starts_with(".locator-"))
        .expect("the locators were removed");
    assert!(last_locator < first_staging, "{removed:?}");
    assert!(position(".creating-journal").is_some(), "{removed:?}");
    assert_eq!(files_left(&database), [".lock", ".t1-attempts"]);
}

/// H4, the failure half of R2: a key file that cannot go keeps every locator,
/// the attempt list and the staging files, so the next clearing still finds the
/// marker beside it.
#[test]
fn a_key_file_that_cannot_be_removed_keeps_the_staging_database_and_every_locator() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    plant_a_profile_whose_database_moved_away(&database);
    leave_staging_files(&database);
    drop(ProfileLock::acquire(&database).unwrap());
    let before = snapshot(directory.path());
    let recording = RecordingRemovals::failing(".rootkey");

    let result = clear_over(&database, &recording);

    assert_eq!(result, Err(StoreError::Io(io::ErrorKind::Other)));
    assert_eq!(snapshot(directory.path()), before);
}

/// H5: a staging database is never created beside a key
/// file, whatever its bytes, so a staging file is never born beside a key file
/// it did not precede. Nothing is created and the key file is kept byte for
/// byte.
#[test]
fn a_staging_database_is_never_created_beside_a_key_file() {
    let malformed = b"\x01 not a key file".to_vec();
    let oversized = vec![1; KEY_FILE_MAX_LEN + 1];
    for planted in [None, Some(malformed), Some(oversized)] {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        match &planted {
            None => create(&database, &key_file(0x20), None).unwrap(),
            Some(bytes) => {
                pigeon_test_support::files::write(key_file_path(&database), bytes).unwrap();
            }
        }
        let mut lock = ProfileLock::acquire(&database).unwrap();
        let before = snapshot(directory.path());

        let refused = KeyFiles::new(&database, &PlatformFiles)
            .unwrap()
            .create_staging_database(&mut lock, &database_key());

        let case = planted.as_ref().map_or(0, Vec::len);
        assert_eq!(
            refused.err(),
            Some(StoreError::KeyFile(KeyFileError::AlreadyExists)),
            "planted {case} bytes"
        );
        assert_eq!(snapshot(directory.path()), before, "planted {case} bytes");
    }
}

/// The names that a caller tells the user to remove are the files the clearing
/// removes: each is there before the clearing and gone after it, and the list
/// is the key file, the staging database and its journal, in that order.
#[test]
fn the_incomplete_creation_file_names_are_the_files_the_clearing_removes() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x20), None).unwrap();
    leave_staging_files(&database);
    let names = KeyFiles::new(&database, &PlatformFiles)
        .unwrap()
        .incomplete_creation_file_names();
    assert_eq!(
        names,
        [
            "profile.db.rootkey",
            "profile.db.creating",
            "profile.db.creating-journal"
        ]
    );
    for name in &names {
        assert!(directory.path().join(name).is_file(), "{name:?} before");
    }

    clear_over(&database, &PlatformFiles).unwrap();

    for name in &names {
        assert!(!directory.path().join(name).exists(), "{name:?} after");
    }
}

/// The directory the names are in is the canonical one: a database path that is a symlink to a
/// file elsewhere has its files, and so its names and its directory, beside the file it points at.
#[test]
fn the_incomplete_creation_names_and_directory_follow_the_canonical_database_path() {
    let directory = tempfile::tempdir().unwrap();
    let (spelled, target) = (directory.path().join("a"), directory.path().join("b"));
    pigeon_test_support::files::create_dir(&spelled).unwrap();
    pigeon_test_support::files::create_dir(&target).unwrap();
    pigeon_test_support::files::write(target.join("x"), b"").unwrap();
    if !symlink(target.join("x").to_str().unwrap(), &spelled.join("new.db")) {
        return;
    }

    let files = KeyFiles::new(&spelled.join("new.db"), &PlatformFiles).unwrap();

    assert_eq!(
        files.profile_directory(),
        std::fs::canonicalize(&target).unwrap()
    );
    assert_eq!(files.incomplete_creation_file_names()[0], "x.rootkey");
}
