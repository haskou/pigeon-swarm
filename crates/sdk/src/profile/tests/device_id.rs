// SPDX-License-Identifier: AGPL-3.0-only
//! The device id a profile keeps (PS-685): a real `SQLCipher` profile with the
//! production Argon2id, a real seed and real accounts.

use std::path::PathBuf;

use super::*;
use crate::kdf_slots::exclusive_memory_lock;
use crate::profile::device_id::{RECORD_NAME, STAGING_SUFFIX, create_database};
use pigeon_crypto::local_protection::database_key::{DatabaseKey, create_database_key};

const SEED: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const PASSWORD: &[u8] = b"device id test password";

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

fn path(directory: &tempfile::TempDir) -> PathBuf {
    directory.path().join("profile.db")
}

fn open_as(path: &std::path::Path, device_id: DeviceId) -> Result<Profile, ProfileError> {
    let _lock = exclusive_memory_lock();
    Profile::open_or_create_as_device(path, PASSWORD, SEED, device_id)
}

fn open(path: &std::path::Path) -> Profile {
    let _lock = exclusive_memory_lock();
    Profile::open_or_create(path, PASSWORD, SEED).unwrap()
}

#[test]
fn the_first_device_of_an_account_gets_id_one() {
    let directory = tempfile::tempdir().unwrap();

    let profile = open(&path(&directory));

    assert_eq!(profile.device_id(), id(1));
}

#[test]
fn a_profile_made_for_device_two_holds_id_two() {
    let directory = tempfile::tempdir().unwrap();

    let profile = open_as(&path(&directory), id(2)).unwrap();

    assert_eq!(profile.device_id(), id(2));
}

#[test]
fn a_device_two_profile_reopened_without_asking_keeps_id_two() {
    let directory = tempfile::tempdir().unwrap();
    open_as(&path(&directory), id(2)).unwrap();

    let reopened = open(&path(&directory));

    assert_eq!(reopened.device_id(), id(2));
}

#[test]
fn a_device_two_profile_reopened_asking_for_id_three_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    open_as(&path(&directory), id(2)).unwrap();

    let refused = open_as(&path(&directory), id(3)).err().unwrap();

    assert!(matches!(refused, ProfileError::DeviceIdMismatch));
}

#[test]
fn a_first_device_profile_asked_for_id_two_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    open(&path(&directory));

    let refused = open_as(&path(&directory), id(2)).err().unwrap();

    assert!(matches!(refused, ProfileError::DeviceIdMismatch));
}

#[test]
fn a_profile_that_predates_the_record_is_device_one_and_refuses_another_id() {
    let directory = tempfile::tempdir().unwrap();
    let profile = open(&path(&directory));
    profile.database.delete(RECORD_NAME).unwrap();

    let refused = open_as(&path(&directory), id(2)).err().unwrap();
    let reopened = open(&path(&directory));

    assert!(matches!(refused, ProfileError::DeviceIdMismatch));
    assert_eq!(reopened.device_id(), id(1));
}

#[test]
fn a_stored_record_that_is_not_one_valid_id_is_refused_and_left_alone() {
    let directory = tempfile::tempdir().unwrap();
    let profile = open(&path(&directory));
    for malformed in [&[0_u8][..], &[128], &[1, 2], &[]] {
        profile.database.put(RECORD_NAME, malformed).unwrap();

        let _lock = exclusive_memory_lock();
        let refused = Profile::open_or_create(&path(&directory), PASSWORD, SEED)
            .err()
            .unwrap();

        assert!(matches!(refused, ProfileError::DeviceIdMalformed));
        assert_eq!(
            &*profile.database.get(RECORD_NAME).unwrap().unwrap(),
            malformed
        );
    }
}

#[test]
fn the_account_of_a_profile_carries_the_profile_device_id_and_registration_id() {
    let directory = tempfile::tempdir().unwrap();
    let profile = open_as(&path(&directory), id(2)).unwrap();

    let account = profile.account(SEED).unwrap();

    assert_eq!(account.device_id(), id(2));
    assert_eq!(
        account.registration_id(),
        profile.device().registration_id()
    );
}

#[test]
fn the_account_of_a_profile_refuses_a_seed_that_is_not_canonical_without_echoing_it() {
    let directory = tempfile::tempdir().unwrap();
    let profile = open(&path(&directory));

    let error = profile.account(b"SECRETSEED").err().unwrap();

    assert!(!error.to_string().contains("SECRETSEED"));
}

// ---- the record is written by the creation itself ------------------------------

/// A database key from a real root key (the profile's own).
fn a_database_key(profile: &Profile) -> DatabaseKey {
    create_database_key(&profile.root_key).unwrap().0
}

#[test]
fn a_database_made_for_a_new_profile_holds_the_device_id_record_when_creation_returns() {
    let directory = tempfile::tempdir().unwrap();
    let profile = open(&path(&directory));
    let key = a_database_key(&profile);
    let new_path = directory.path().join("second.db");

    let database = create_database(&new_path, &key, Some(id(2))).unwrap();

    // Read straight from the creation, before any open step could add it.
    assert_eq!(&*database.get(RECORD_NAME).unwrap().unwrap(), &[2]);
}

#[test]
fn a_database_made_without_a_requested_id_holds_the_first_id() {
    let directory = tempfile::tempdir().unwrap();
    let profile = open(&path(&directory));
    let key = a_database_key(&profile);
    let new_path = directory.path().join("second.db");

    let database = create_database(&new_path, &key, None).unwrap();

    assert_eq!(&*database.get(RECORD_NAME).unwrap().unwrap(), &[1]);
}

#[test]
fn creation_leaves_no_staging_file_behind() {
    let directory = tempfile::tempdir().unwrap();
    let profile = open(&path(&directory));
    let key = a_database_key(&profile);
    let new_path = directory.path().join("second.db");

    create_database(&new_path, &key, Some(id(2))).unwrap();

    let mut staging = new_path.clone().into_os_string();
    staging.push(STAGING_SUFFIX);
    assert!(new_path.is_file());
    assert!(!std::path::Path::new(&staging).exists());
}

#[test]
fn a_staging_file_left_by_a_crashed_creation_is_replaced() {
    let directory = tempfile::tempdir().unwrap();
    let profile = open(&path(&directory));
    let key = a_database_key(&profile);
    let new_path = directory.path().join("second.db");
    let mut staging = new_path.clone().into_os_string();
    staging.push(STAGING_SUFFIX);
    std::fs::write(&staging, b"left by a crash").unwrap();

    let database = create_database(&new_path, &key, Some(id(3))).unwrap();

    assert_eq!(&*database.get(RECORD_NAME).unwrap().unwrap(), &[3]);
}
