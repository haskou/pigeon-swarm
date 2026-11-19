// SPDX-License-Identifier: AGPL-3.0-only
//! The write order of a kind change and of a root key replacement, with a crash between every step.

use super::support::{Keychain, create, key_file, locator, locator_path, wrap_of_kind};
use pigeon_crypto::local_protection::WrappedRootKey;
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_platform::key_files::{KeyFileTarget, ReadError, StagingPromotion};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{FileSystem, KeyFiles, KindChanged, PlatformFiles};
use std::cell::Cell;
use std::io;
use std::path::Path;

/// The real file system, except that the mutating operation number
/// `crash_at` (0-based) fails without happening, like a crash before it.
struct CrashingFiles {
    crash_at: usize,
    operations: Cell<usize>,
}

impl CrashingFiles {
    fn step(&self) -> io::Result<()> {
        let now = self.operations.get();
        self.operations.set(now + 1);
        if now == self.crash_at {
            Err(io::Error::other("simulated crash"))
        } else {
            Ok(())
        }
    }
}

impl FileSystem for CrashingFiles {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        self.step()?;
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        self.step()?;
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        self.step()?;
        PlatformFiles.remove(target)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        self.step()?;
        PlatformFiles.restrict_to_owner(path)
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

/// ADR 0008 section 2.10 "Changing the kind": a crash before step 1, between
/// 1 and 2, and between 2 and 3 always leaves a key file whose kind has its
/// locator; the stray locator stays (it goes only after a real unlock under
/// the file's kind, PS-247: `tests/it/database.rs`,
/// `the_locators_of_other_kinds_go_only_after_an_unlock_under_the_stored_kind`).
/// After step 2 a failure is no error (card PS-843, holder SL-HOLD-PS843-r2 2/6
/// W5): the old locator that could not go is reported as `OldFactorKept`, and its
/// name is already listed, so the source is asked to remove nothing before it.
#[test]
fn a_crash_between_any_two_steps_of_a_kind_change_leaves_an_openable_pair() {
    // T1 (0x10) to T0 (0x01): (0) write locator-01, (1) write rootkey, (2) remove locator-10.
    for (crash_at, expected_kind) in [(0, 0x10), (1, 0x10), (2, 0x01), (usize::MAX, 0x01)] {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();

        let crashing = CrashingFiles {
            crash_at,
            operations: Cell::new(0),
        };
        let mut profile_lock = ProfileLock::acquire(&database).unwrap();
        let source = Keychain::deleting();
        let result = KeyFiles::new(&database, &crashing).unwrap().change_kind(
            &mut profile_lock,
            &wrap_of_kind(0x01),
            Some(&locator(0x01)),
            &source,
        );
        match crash_at {
            0 | 1 => assert!(result.is_err(), "crash at {crash_at}"),
            2 => assert_eq!(result, Ok(KindChanged::OldFactorKept)),
            _ => assert_eq!(result, Ok(KindChanged::Complete)),
        }
        assert_eq!(
            source.removals(),
            usize::from(crash_at == usize::MAX),
            "crash at {crash_at}"
        );

        let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
        let (read, found) = files.read_for_unlock().unwrap();
        assert_eq!(read.factor_kind(), expected_kind, "crash at {crash_at}");
        assert_eq!(found.map(|locator| locator.kind()), Some(expected_kind));

        // Nothing is removed by the crash or by the read (section 2.3 rule 1).
        // A crash after step (0) and before step (2) completes leaves the stray.
        let stray_left = matches!(crash_at, 1 | 2);
        let other = if expected_kind == 0x01 { 0x10 } else { 0x01 };
        assert!(locator_path(&database, expected_kind).exists());
        assert_eq!(
            locator_path(&database, other).exists(),
            stray_left,
            "crash at {crash_at}"
        );
    }
}

#[test]
fn a_move_from_password_only_to_a_factor_and_back_keeps_the_order() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    files
        .create(&mut profile_lock, &key_file(0x20), None)
        .unwrap();
    let source = Keychain::never_asked();
    assert_eq!(
        files.change_kind(&mut profile_lock, &wrap_of_kind(0x20), None, &source),
        Err(StoreError::KeyFile(KeyFileError::KindMismatch)),
        "no change"
    );
    assert_eq!(
        files.change_kind(&mut profile_lock, &wrap_of_kind(0x01), None, &source),
        Err(StoreError::KeyFile(KeyFileError::KindMismatch)),
        "locator missing"
    );
    assert_eq!(
        files.change_kind(
            &mut profile_lock,
            &wrap_of_kind(0x01),
            Some(&locator(0x01)),
            &source
        ),
        Ok(KindChanged::Complete)
    );
    assert_eq!(files.read_for_unlock().unwrap().0.factor_kind(), 0x01);
    assert_eq!(
        files.change_kind(&mut profile_lock, &wrap_of_kind(0x20), None, &source),
        Ok(KindChanged::Complete)
    );
    assert_eq!(files.read_for_unlock().unwrap().1, None);
    assert!(!locator_path(&database, 0x01).exists());
}

#[test]
fn replacing_the_root_key_keeps_the_kind_and_the_database_key() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    files
        .create(&mut profile_lock, &key_file(0x20), None)
        .unwrap();
    let stored_database_key = files.read_for_unlock().unwrap().0.database_key;
    assert_eq!(
        files.replace_root_key(&mut profile_lock, &wrap_of_kind(0x10)),
        Err(StoreError::KeyFile(KeyFileError::KindMismatch))
    );

    // A different root-key wrap of the same kind: only the root key changes.
    let mut bytes = wrap_of_kind(0x20).to_bytes();
    bytes[40] ^= 0xff;
    let new_root = WrappedRootKey::from_bytes(&bytes).unwrap();
    files
        .replace_root_key(&mut profile_lock, &new_root)
        .unwrap();
    let (read, _) = files.read_for_unlock().unwrap();
    assert!(read.root_key == new_root);
    assert!(
        read.database_key == stored_database_key,
        "the database key is carried over"
    );
}

#[test]
fn a_kind_change_keeps_the_database_key() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let mut original = key_file(0x20);
    original.database_key =
        WrappedDatabaseKey::from_bytes(&[[1].as_slice(), &[0x5a; 60]].concat()).unwrap();
    files.create(&mut profile_lock, &original, None).unwrap();
    assert_eq!(
        files.change_kind(
            &mut profile_lock,
            &wrap_of_kind(0x01),
            Some(&locator(0x01)),
            &Keychain::never_asked()
        ),
        Ok(KindChanged::Complete)
    );
    assert!(files.read_for_unlock().unwrap().0.database_key == original.database_key);
}
