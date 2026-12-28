// SPDX-License-Identifier: AGPL-3.0-only
//! A profile file has one open `Profile` at a time: the object owns the one
//! linking state of the profile (rule A1 of ADR 0025 section 2.8.4), so a
//! second open of the file, in this process or another, is refused. Real
//! `SQLCipher` profiles with the production Argon2id.

use super::*;
use crate::identifiers::DeviceId as SdkDeviceId;
use crate::profile::environment::ProfileEnvironment;
use pigeon_platform::profile_lock::lock_path;
use pigeon_store::error::KeyFileError;

use crate::error::StoreCause;

#[test]
fn a_second_profile_on_the_same_file_is_refused_while_the_first_is_open() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let _first = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();

    let second = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED);

    assert!(matches!(second, Err(ProfileError::AlreadyOpen)));
}

#[test]
fn every_way_to_open_the_file_is_refused_while_a_profile_is_open() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let _first = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    let seed = crate::test_support::seed::from_provisioning(SEED).unwrap();

    let results = [
        Profile::open_or_create_as_device_in(
            &path,
            PASSWORD.as_bytes(),
            SEED,
            SdkDeviceId::from_crypto(device_one()),
            &ProfileEnvironment::for_open(),
        )
        .err(),
        Profile::open_existing_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open())
            .err(),
        Profile::create_with_seed_as_device(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            device_one(),
            &crate::profile::environment::ProfileEnvironment::for_open(),
        )
        .err(),
        Profile::open_unconfirmed_with_seed(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            &crate::profile::environment::ProfileEnvironment::for_open(),
        )
        .err(),
    ];

    for refused in results {
        assert!(matches!(refused, Some(ProfileError::AlreadyOpen)));
    }
}

#[test]
fn the_profile_opens_again_once_the_first_is_dropped() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    drop(Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap());

    let again = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED);

    assert!(again.is_ok());
}

#[test]
fn two_profile_files_in_one_directory_are_open_together() {
    let directory = tempfile::tempdir().unwrap();
    let _one = Profile::open_or_create(&directory.path().join("one.db"), PASSWORD.as_bytes(), SEED)
        .unwrap();

    let two = Profile::open_or_create(&directory.path().join("two.db"), PASSWORD.as_bytes(), SEED);

    assert!(two.is_ok());
}

#[test]
fn a_refused_open_leaves_the_profile_files_as_they_were() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let _first = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    let before = key_file_bytes(&directory);

    let refused = Profile::open_or_create(&path, b"another password", SEED);

    assert!(matches!(refused, Err(ProfileError::AlreadyOpen)));
    assert_eq!(key_file_bytes(&directory), before);
}

#[test]
fn the_refusal_names_no_path_and_no_secret() {
    let shown = format!(
        "{} {:?}",
        ProfileError::AlreadyOpen,
        ProfileError::AlreadyOpen
    );

    assert!(!shown.contains('/'));
    assert!(!shown.contains(PASSWORD));
}

#[test]
fn the_lock_sidecar_sits_beside_the_database_and_survives_the_profile() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);

    drop(Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap());

    assert_eq!(lock_path(&path), directory.path().join("profile.db.lock"));
    assert!(lock_path(&path).is_file());
}

#[test]
fn the_play_of_a_second_process_opens_a_second_handle_in_unit_tests_only() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let _first = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();

    let second =
        Profile::sharing_the_file(|| Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED));
    let third = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED);

    assert!(second.is_ok());
    assert!(matches!(third, Err(ProfileError::AlreadyOpen)));
}

fn device_one() -> DeviceId {
    DeviceId::new(1).unwrap()
}

/// The open that is handed a held lock (the
/// activation of a new device) refuses the lock of another database before it
/// reads the profile: there is no key file at this path, so a read would say
/// there is no profile, and no file is written next to the path.
#[test]
fn an_open_handed_the_lock_of_another_database_is_refused_before_any_file_is_read() {
    let directory = tempfile::tempdir().unwrap();
    let lock_of_another = ProfileLock::acquire(&directory.path().join("other.db")).unwrap();

    let refused = Profile::open_with_lock(
        &directory.path().join("profile.db"),
        PASSWORD.as_bytes(),
        lock_of_another,
    );

    assert!(matches!(
        refused,
        Err(ProfileError::Store(StoreCause(StoreError::KeyFile(
            KeyFileError::LockOfAnotherDatabase
        ))))
    ));
    let names: Vec<_> = std::fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, ["other.db.lock"]);
}

/// The profile keeps the lock it is handed for as long as it lives.
#[test]
fn an_open_handed_its_own_lock_keeps_it_while_the_profile_lives() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let held = ProfileLock::acquire(&path).unwrap();

    let opened = Profile::open_with_lock(&path, PASSWORD.as_bytes(), held).unwrap();

    assert!(matches!(
        ProfileLock::acquire(&path),
        Err(pigeon_platform::profile_lock::LockError::AlreadyHeld)
    ));
    drop(opened);
    assert!(ProfileLock::acquire(&path).is_ok());
}
