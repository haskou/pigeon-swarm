// SPDX-License-Identifier: AGPL-3.0-only
//! The removal of the locators of other kinds after an unlock, and the refusals of a token that does not match.

use super::support::hardware_profile::{hardware_key_file, unlocked_kind_of};
use super::support::keys::{locator_path, real_keys};
use super::support::stray_fixtures::{SUPERSEDED, listed, plant_t1_locator, t1_name};
use crate::file_doubles::CountingFiles;
use crate::shared::with_environment;
use pigeon_crypto::kdf::cost::test_cost;
use pigeon_crypto::local_protection::change_password;
use pigeon_crypto::password::Password;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{KeyFiles, Locator, PlatformFiles};

/// ADR 0008 section 2.10: after a real unlock of a password-only
/// key file, the stray locators a crashed kind change left behind go, with the
/// kind taken from the unlock itself. The stray T1 locator is canonical: its
/// name is listed first, then it goes.
#[test]
fn the_locators_of_other_kinds_go_only_after_an_unlock_under_the_stored_kind() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::with_kdf_cost(&database, &PlatformFiles, test_cost::policy()).unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let (_, _, key_file) = real_keys();
    files
        .create(
            &mut profile_lock,
            &key_file,
            None,
            &KeyProtectionCharter::mint(),
        )
        .unwrap();
    pigeon_test_support::files::write(locator_path(&database, 0x02), b"left by a crash").unwrap();
    plant_t1_locator(&database, &t1_name(1));

    files
        .remove_other_locators(&mut profile_lock, unlocked_kind_of(&key_file))
        .unwrap();
    assert!(!locator_path(&database, 0x02).exists());
    assert!(!locator_path(&database, 0x10).exists());
    assert_eq!(listed(&database), [(SUPERSEDED, t1_name(1))]);
}

/// An unlock token of another kind (here a real
/// password-only unlock of another profile) cannot delete the hardware
/// locator of a `windows-tpm` profile, nor its stray T1 locator: the call is
/// refused before any removal.
#[test]
fn a_token_of_another_kind_cannot_delete_a_hardware_locator() {
    let directory = tempfile::tempdir().unwrap();
    let counting = CountingFiles::default();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::with_kdf_cost(&database, &counting, test_cost::policy()).unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    files
        .create(
            &mut profile_lock,
            &hardware_key_file(),
            Some(&Locator::new(0x02, vec![0x01; 284]).unwrap()),
            &KeyProtectionCharter::mint(),
        )
        .unwrap();
    pigeon_test_support::files::write(locator_path(&database, 0x10), b"left by a crash").unwrap();
    let (_, _, other_profile) = real_keys();

    assert_eq!(
        files.remove_other_locators(&mut profile_lock, unlocked_kind_of(&other_profile)),
        Err(StoreError::KeyFile(KeyFileError::UnlockTokenMismatch))
    );
    assert_eq!(counting.removals.get(), 0, "nothing removed");
    assert!(
        locator_path(&database, 0x02).exists(),
        "hardware locator kept"
    );
    assert!(locator_path(&database, 0x10).exists());
}

/// A token of the right kind from
/// another key file (here a real password-only unlock of another profile, kind
/// `0x20` like the stored one) removes nothing: the call is refused before any
/// removal and the stray locators stay.
#[test]
fn a_token_of_another_key_file_of_the_same_kind_removes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let counting = CountingFiles::default();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::with_kdf_cost(&database, &counting, test_cost::policy()).unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let (_, _, key_file) = real_keys();
    files
        .create(
            &mut profile_lock,
            &key_file,
            None,
            &KeyProtectionCharter::mint(),
        )
        .unwrap();
    for stray in [0x02, 0x10] {
        pigeon_test_support::files::write(locator_path(&database, stray), b"left by a crash")
            .unwrap();
    }
    let (_, _, other_profile) = real_keys();
    let token = unlocked_kind_of(&other_profile);
    assert_eq!(token.id(), key_file.factor_kind(), "same kind");

    assert_eq!(
        files.remove_other_locators(&mut profile_lock, token),
        Err(StoreError::KeyFile(KeyFileError::UnlockTokenMismatch))
    );
    assert_eq!(counting.removals.get(), 0, "nothing removed");
    assert!(locator_path(&database, 0x02).exists());
    assert!(locator_path(&database, 0x10).exists());
}

/// A token taken before a re-wrap of the same
/// key file (here a password change, stored with `replace_root_key`) names
/// neither the new wrap nor anything else on disk, so it removes nothing.
#[test]
fn a_token_from_before_a_re_wrap_removes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let counting = CountingFiles::default();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::with_kdf_cost(&database, &counting, test_cost::policy()).unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let (_, _, key_file) = real_keys();
    files
        .create(
            &mut profile_lock,
            &key_file,
            None,
            &KeyProtectionCharter::mint(),
        )
        .unwrap();
    for stray in [0x02, 0x10] {
        pigeon_test_support::files::write(locator_path(&database, stray), b"left by a crash")
            .unwrap();
    }
    let token = unlocked_kind_of(&key_file);
    let old = Password::for_unlock("store test password").unwrap();
    let new = Password::for_set("a new store password").unwrap();
    let rewrapped = {
        with_environment(|environment| {
            change_password(
                &key_file.root_key,
                &old,
                &new,
                environment,
                &KeyProtectionCharter::mint(),
            )
            .unwrap()
        })
    };
    files
        .replace_root_key(&mut profile_lock, &rewrapped, &KeyProtectionCharter::mint())
        .unwrap();

    assert_eq!(
        files.remove_other_locators(&mut profile_lock, token),
        Err(StoreError::KeyFile(KeyFileError::UnlockTokenMismatch))
    );
    assert_eq!(counting.removals.get(), 0, "nothing removed");
    assert!(locator_path(&database, 0x02).exists());
    assert!(locator_path(&database, 0x10).exists());
}

/// A token that names the stored key
/// file of `two.db` (a real unlock of it), passed with the lock of `one.db`,
/// removes nothing. The refusal comes before the key file is read: not one
/// file operation happens, and the stray locators of `two.db` stay.
#[test]
fn a_locator_removal_with_the_lock_of_another_database_is_refused_before_any_file_operation() {
    let directory = tempfile::tempdir().unwrap();
    let one = directory.path().join("one.db");
    let two = directory.path().join("two.db");
    let (_, _, key_file) = real_keys();
    let mut lock_of_two = ProfileLock::acquire(&two).unwrap();
    KeyFiles::with_kdf_cost(&two, &PlatformFiles, test_cost::policy())
        .unwrap()
        .create(
            &mut lock_of_two,
            &key_file,
            None,
            &KeyProtectionCharter::mint(),
        )
        .unwrap();
    drop(lock_of_two);
    for stray in [0x02, 0x10] {
        pigeon_test_support::files::write(locator_path(&two, stray), b"left by a crash").unwrap();
    }
    let token = unlocked_kind_of(&key_file);
    let mut lock_of_one = ProfileLock::acquire(&one).unwrap();
    let counting = CountingFiles::default();
    let counted_files_of_two =
        KeyFiles::with_kdf_cost(&two, &counting, test_cost::policy()).unwrap();

    assert_eq!(
        counted_files_of_two.remove_other_locators(&mut lock_of_one, token),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(counting.calls.get(), 0, "no read, write or remove");
    assert!(locator_path(&two, 0x02).exists());
    assert!(locator_path(&two, 0x10).exists());
}
