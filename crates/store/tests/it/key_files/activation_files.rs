// SPDX-License-Identifier: AGPL-3.0-only
//! The files of an activation, under the lock (PS-866).

use super::support::{
    CountingFiles, RecordingRemovals, create, directory_listing, files_left, key_file,
    key_file_path, listed_names, locator, locator_path, sibling,
};
use pigeon_platform::key_files::{KeyFileTarget, ReadError, StagingPromotion};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{FileSystem, KeyFiles, PlatformFiles};
use std::io;
use std::path::Path;

/// `<db>.creating` and `<db>.creating-journal`, the staging database of an
/// activation and its journal, with the bytes given.
fn leave_staging_files(database: &Path) {
    crate::test_files::write(sibling(database, ".creating"), b"a half-written database").unwrap();
    crate::test_files::write(sibling(database, ".creating-journal"), b"its journal").unwrap();
}

/// The cleanup of an activation that did not finish removes its staging
/// database and the journal of it, the key file and every locator, under the
/// lock of the database; the lock sidecar stays, and the attempt list that names
/// the item of the T1 locator (card PS-963).
#[test]
fn clearing_an_incomplete_creation_removes_the_staging_files_the_key_file_and_every_locator() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    leave_staging_files(&database);
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();

    KeyFiles::new(&database, &PlatformFiles)
        .unwrap()
        .clear_incomplete_creation(&mut profile_lock)
        .unwrap();

    assert_eq!(files_left(&database), [".lock", ".t1-attempts"]);
    assert_eq!(listed_names(&database), [vec![0x10; 284]]);
}

/// With the lock of another database the cleanup makes no call through the
/// file system port and every file of this profile stays, its staging files
/// included: holding some lock never removes the key file of another creator.
#[test]
fn clearing_with_the_lock_of_another_database_keeps_every_file_of_this_one() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("two.db");
    create(&database, &key_file(0x20), None).unwrap();
    leave_staging_files(&database);
    let before = directory_listing(directory.path());
    let mut lock_of_one = ProfileLock::acquire(&directory.path().join("one.db")).unwrap();
    let counting = CountingFiles::default();

    assert_eq!(
        KeyFiles::new(&database, &counting)
            .unwrap()
            .clear_incomplete_creation(&mut lock_of_one),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(counting.calls.get(), 0);
    let mut expected = before;
    expected.push("one.db.lock".to_owned());
    expected.sort();
    assert_eq!(directory_listing(directory.path()), expected);
}

/// The real file system, except that the database path reads as `answer`
/// (review SL-PS865 INFO: the database check of the cleanup goes through the
/// port, so a double can make it fail).
struct DatabaseCheck {
    answer: fn() -> io::Result<bool>,
}

impl FileSystem for DatabaseCheck {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        PlatformFiles.remove(target)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }

    fn is_regular_file(&self, _path: &Path) -> io::Result<bool> {
        (self.answer)()
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        PlatformFiles.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'lock>,
        prepared: pigeon_platform::keystore::PreparedLocator,
    ) -> Result<
        pigeon_platform::key_files::RecordedAttempt<'lock>,
        pigeon_platform::key_files::RecordAttemptError,
    > {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        names: &[pigeon_platform::keystore::KeyLocator],
    ) -> std::io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        name: pigeon_store::key_files::SupersededName,
    ) -> Result<(), pigeon_platform::key_files::RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
    }
}

/// A database file that the port reports keeps the key file and the staging
/// files: they may be the files of the profile that database is.
#[test]
fn a_database_file_the_port_reports_keeps_the_key_file_and_the_staging_files() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x20), None).unwrap();
    leave_staging_files(&database);
    let before = directory_listing(directory.path());
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let files = DatabaseCheck {
        answer: || Ok(true),
    };

    assert_eq!(
        KeyFiles::new(&database, &files)
            .unwrap()
            .clear_incomplete_creation(&mut profile_lock),
        Err(StoreError::DatabaseFile)
    );
    assert_eq!(directory_listing(directory.path()), before);
}

/// A database path that cannot be inspected is never taken for a free one:
/// the cleanup stops with nothing removed.
#[test]
fn a_database_path_the_port_cannot_inspect_stops_the_cleanup_with_nothing_removed() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x20), None).unwrap();
    leave_staging_files(&database);
    let before = directory_listing(directory.path());
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let files = DatabaseCheck {
        answer: || Err(io::Error::from(io::ErrorKind::PermissionDenied)),
    };

    assert_eq!(
        KeyFiles::new(&database, &files)
            .unwrap()
            .clear_incomplete_creation(&mut profile_lock),
        Err(StoreError::Io(io::ErrorKind::PermissionDenied))
    );
    assert_eq!(directory_listing(directory.path()), before);
}

/// The staging files of a creation go without its key file: what the creation
/// of a profile removes before and after it builds its database, with the key
/// file it has just made in place.
#[test]
fn removing_the_staging_files_keeps_the_key_file() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x20), None).unwrap();
    leave_staging_files(&database);
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();

    KeyFiles::new(&database, &PlatformFiles)
        .unwrap()
        .remove_staging(&mut profile_lock)
        .unwrap();

    assert_eq!(files_left(&database), [".lock", ".rootkey"]);
}

/// With the lock of another database no staging file goes and no call is
/// made through the port.
#[test]
fn removing_the_staging_files_with_the_lock_of_another_database_removes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("two.db");
    leave_staging_files(&database);
    let mut lock_of_one = ProfileLock::acquire(&directory.path().join("one.db")).unwrap();
    let counting = CountingFiles::default();

    assert_eq!(
        KeyFiles::new(&database, &counting)
            .unwrap()
            .remove_staging(&mut lock_of_one),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(counting.calls.get(), 0);
    assert_eq!(files_left(&database), [".creating", ".creating-journal"]);
}

/// The staging database becomes the database in one rename, under the lock.
#[test]
fn promoting_the_staging_database_moves_it_onto_the_database_path() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    crate::test_files::write(sibling(&database, ".creating"), b"the built database").unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();

    KeyFiles::new(&database, &PlatformFiles)
        .unwrap()
        .promote_staging(&mut profile_lock)
        .unwrap();

    assert_eq!(std::fs::read(&database).unwrap(), b"the built database");
    assert_eq!(files_left(&database), ["", ".lock"]);
}

/// With the lock of another database nothing is renamed and no call is made
/// through the port.
#[test]
fn promoting_with_the_lock_of_another_database_moves_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("two.db");
    crate::test_files::write(sibling(&database, ".creating"), b"the built database").unwrap();
    let mut lock_of_one = ProfileLock::acquire(&directory.path().join("one.db")).unwrap();
    let counting = CountingFiles::default();

    assert_eq!(
        KeyFiles::new(&database, &counting)
            .unwrap()
            .promote_staging(&mut lock_of_one),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(counting.calls.get(), 0);
    assert_eq!(files_left(&database), [".creating"]);
}

/// A database file that is already there is never replaced by the rename: it
/// is a profile, and the staging database stays for the cleanup. The refusal
/// comes before the port is asked for the rename (card PS-880).
#[test]
fn promoting_onto_a_database_file_is_refused_and_replaces_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    crate::test_files::write(&database, b"the database of someone else").unwrap();
    crate::test_files::write(sibling(&database, ".creating"), b"the built database").unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let counting = CountingFiles::default();

    assert_eq!(
        KeyFiles::new(&database, &counting)
            .unwrap()
            .promote_staging(&mut profile_lock),
        Err(StoreError::DatabaseFile)
    );
    assert_eq!(counting.promotions.get(), 0);
    assert_eq!(
        std::fs::read(&database).unwrap(),
        b"the database of someone else"
    );
    assert!(sibling(&database, ".creating").exists());
}

/// A database path that cannot be read is an error of the port, never a path
/// with no database on it: the cleanup removes a key file only after this
/// answer. A regular file as a parent directory fails with `ENOTDIR`, not with
/// `NotFound` (review SL-PS866 L1).
#[test]
fn a_database_path_that_cannot_be_read_is_an_error() {
    let directory = tempfile::tempdir().unwrap();
    let regular_file = directory.path().join("regular");
    crate::test_files::write(&regular_file, b"not a directory").unwrap();

    let answer = PlatformFiles.is_regular_file(&regular_file.join("profile.db"));

    assert!(answer.is_err(), "{answer:?}");
}

/// A key file that stays keeps its locators: a locator removed while its key
/// file stays is key loss for tiers T0 and T1 (review SL-PS866 L2). It keeps the
/// staging database beside it too, the proof that it is a leftover.
#[test]
fn a_key_file_that_cannot_be_cleared_keeps_every_locator() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    leave_staging_files(&database);
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let recording = RecordingRemovals::failing(".rootkey");

    let result = KeyFiles::new(&database, &recording)
        .unwrap()
        .clear_incomplete_creation(&mut profile_lock);

    assert_eq!(result, Err(StoreError::Io(io::ErrorKind::Other)));
    assert!(key_file_path(&database).exists());
    assert!(locator_path(&database, 0x10).exists());
    assert!(sibling(&database, ".creating").exists());
    let removed = recording.removed.into_inner();
    assert!(
        !removed
            .iter()
            .any(|suffix| suffix.starts_with(".locator") || suffix.starts_with(".creating")),
        "{removed:?}"
    );
}

/// A staging file that stays does not keep the key file of the creation that
/// did not finish, which would block the next attempt: the key file and the
/// locators go first, and the failure is reported after the journal was tried
/// too (review SL-PS866 L3).
#[test]
fn a_staging_file_that_cannot_be_cleared_still_clears_the_key_file() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    leave_staging_files(&database);
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let recording = RecordingRemovals::failing(".creating");

    let result = KeyFiles::new(&database, &recording)
        .unwrap()
        .clear_incomplete_creation(&mut profile_lock);

    assert_eq!(result, Err(StoreError::Io(io::ErrorKind::Other)));
    assert_eq!(
        files_left(&database),
        [".creating", ".lock", ".t1-attempts"]
    );
}

/// A staging database that stays does not keep its journal, which would lie
/// next to the staging database of the next creation (review SL-PS866 L3).
#[test]
fn a_staging_file_that_cannot_be_removed_still_tries_its_journal() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    leave_staging_files(&database);
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let recording = RecordingRemovals::failing(".creating");

    let result = KeyFiles::new(&database, &recording)
        .unwrap()
        .remove_staging(&mut profile_lock);

    assert_eq!(result, Err(StoreError::Io(io::ErrorKind::Other)));
    assert_eq!(files_left(&database), [".creating", ".lock"]);
}
