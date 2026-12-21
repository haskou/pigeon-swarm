// SPDX-License-Identifier: AGPL-3.0-only
//! The write order of a kind change and of a root key replacement. The crash
//! at every step of both is in `key_file_crashes`.

use super::support::{
    Keychain, RecordingRemovals, key_file, key_file_path, locator, locator_path, wrap_of_kind,
};
use pigeon_crypto::local_protection::WrappedRootKey;
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{KeyFiles, KindChanged, PlatformFiles};
use std::path::Path;

/// A password-only profile at `database`: its key files and its held lock.
fn password_only_profile(database: &Path) -> (KeyFiles<'static>, ProfileLock) {
    let files = KeyFiles::new(database, &PlatformFiles).unwrap();
    let mut profile_lock = ProfileLock::acquire(database).unwrap();
    files
        .create(
            &mut profile_lock,
            &key_file(0x20),
            None,
            &KeyProtectionCharter::mint(),
        )
        .unwrap();
    (files, profile_lock)
}

#[test]
fn a_kind_change_to_the_stored_kind_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let (files, mut profile_lock) = password_only_profile(&database);
    assert_eq!(
        files.change_kind(
            &mut profile_lock,
            &wrap_of_kind(0x20),
            None,
            &Keychain::never_asked(),
            &KeyProtectionCharter::mint()
        ),
        Err(StoreError::KeyFile(KeyFileError::KindMismatch))
    );
}

#[test]
fn a_kind_change_to_a_factor_without_its_locator_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let (files, mut profile_lock) = password_only_profile(&database);
    assert_eq!(
        files.change_kind(
            &mut profile_lock,
            &wrap_of_kind(0x01),
            None,
            &Keychain::never_asked(),
            &KeyProtectionCharter::mint()
        ),
        Err(StoreError::KeyFile(KeyFileError::KindMismatch))
    );
    assert_eq!(files.read_for_unlock().unwrap().0.factor_kind(), 0x20);
}

#[test]
fn a_move_from_password_only_to_a_factor_stores_the_factor_and_its_locator() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let (files, mut profile_lock) = password_only_profile(&database);
    assert_eq!(
        files.change_kind(
            &mut profile_lock,
            &wrap_of_kind(0x01),
            Some(&locator(0x01)),
            &Keychain::never_asked(),
            &KeyProtectionCharter::mint()
        ),
        Ok(KindChanged::Complete)
    );
    let (read, found) = files.read_for_unlock().unwrap();
    assert_eq!(read.factor_kind(), 0x01);
    assert_eq!(found, Some(locator(0x01)));
}

/// A move away from password-only has no old locator, so it asks the file
/// system to remove nothing: a failing remove of `<db>.locator-20` cannot turn
/// the change into `OldFactorKept`.
#[test]
fn a_move_from_password_only_removes_no_file() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let (_files, mut profile_lock) = password_only_profile(&database);
    let recording = RecordingRemovals::failing(".locator-20");
    let result = KeyFiles::new(&database, &recording).unwrap().change_kind(
        &mut profile_lock,
        &wrap_of_kind(0x01),
        Some(&locator(0x01)),
        &Keychain::never_asked(),
        &KeyProtectionCharter::mint(),
    );
    assert_eq!(result, Ok(KindChanged::Complete));
    assert_eq!(recording.removed.into_inner(), Vec::<String>::new());
}

#[test]
fn a_move_from_a_factor_back_to_password_only_removes_the_locator() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let (files, mut profile_lock) = password_only_profile(&database);
    let source = Keychain::never_asked();
    let to_factor = files.change_kind(
        &mut profile_lock,
        &wrap_of_kind(0x01),
        Some(&locator(0x01)),
        &source,
        &KeyProtectionCharter::mint(),
    );
    assert_eq!(to_factor, Ok(KindChanged::Complete));
    assert_eq!(
        files.change_kind(
            &mut profile_lock,
            &wrap_of_kind(0x20),
            None,
            &source,
            &KeyProtectionCharter::mint()
        ),
        Ok(KindChanged::Complete)
    );
    assert_eq!(files.read_for_unlock().unwrap().1, None);
    assert!(!locator_path(&database, 0x01).exists());
}

#[test]
fn a_root_key_of_another_kind_is_refused_by_a_replacement() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let (files, mut profile_lock) = password_only_profile(&database);
    let before = std::fs::read(key_file_path(&database)).unwrap();
    assert_eq!(
        files.replace_root_key(
            &mut profile_lock,
            &wrap_of_kind(0x10),
            &KeyProtectionCharter::mint()
        ),
        Err(StoreError::KeyFile(KeyFileError::KindMismatch))
    );
    assert_eq!(std::fs::read(key_file_path(&database)).unwrap(), before);
}

/// A different root-key wrap of the same kind: only the root key changes, and
/// the stored database key is carried over.
#[test]
fn replacing_the_root_key_carries_the_database_key_over() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let (files, mut profile_lock) = password_only_profile(&database);
    let stored_database_key = files.read_for_unlock().unwrap().0.database_key;
    let mut bytes = wrap_of_kind(0x20).to_bytes();
    bytes[40] ^= 0xff;
    let new_root = WrappedRootKey::from_bytes(&bytes).unwrap();
    files
        .replace_root_key(&mut profile_lock, &new_root, &KeyProtectionCharter::mint())
        .unwrap();
    let (read, _) = files.read_for_unlock().unwrap();
    assert!(read.root_key == new_root);
    assert!(read.database_key == stored_database_key);
}

#[test]
fn a_kind_change_keeps_the_database_key() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let mut original = key_file(0x20);
    original.database_key = WrappedDatabaseKey::from_bytes(
        &[[1].as_slice(), &[0x5a; WrappedDatabaseKey::LEN - 1]].concat(),
    )
    .unwrap();
    files
        .create(
            &mut profile_lock,
            &original,
            None,
            &KeyProtectionCharter::mint(),
        )
        .unwrap();
    assert_eq!(
        files.change_kind(
            &mut profile_lock,
            &wrap_of_kind(0x01),
            Some(&locator(0x01)),
            &Keychain::never_asked(),
            &KeyProtectionCharter::mint()
        ),
        Ok(KindChanged::Complete)
    );
    assert!(files.read_for_unlock().unwrap().0.database_key == original.database_key);
}
