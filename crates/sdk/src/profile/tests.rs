// SPDX-License-Identifier: AGPL-3.0-only
//! The profile chain with real keys: Argon2id at its production cost,
//! AES-256-GCM wraps and a real `SQLCipher` file in a temporary directory. No
//! doubles.

use std::{
    fs::{File, OpenOptions},
    path::{Path, PathBuf},
};

use pigeon_crypto::error::LocalProtectionError;

use super::*;

const SEED: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const PASSWORD: &str = "correct horse battery staple";

/// Serializes the 256 MiB Argon2 matrices across test processes (the same
/// lock file as `pigeon-crypto`'s tests, handbook "Toolchain").
fn exclusive_memory_lock() -> File {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(std::env::temp_dir().join("pigeon-crypto-argon2-heavy.lock"))
        .unwrap();
    file.lock().unwrap();
    file
}

fn database_path(directory: &tempfile::TempDir) -> PathBuf {
    directory.path().join("profile.db")
}

fn file_names(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn public_key_of(profile: &Profile) -> Vec<u8> {
    profile
        .device()
        .auth_key()
        .public_key()
        .unwrap()
        .serialize()
        .to_vec()
}

#[test]
fn a_new_profile_is_a_database_and_its_key_file() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();

    Profile::open_or_create(&database_path(&directory), PASSWORD.as_bytes(), SEED).unwrap();

    assert_eq!(
        file_names(directory.path()),
        ["profile.db", "profile.db.rootkey"]
    );
}

#[test]
fn reopening_gives_the_same_registration_id_and_auth_key() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);

    let first = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    let second = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();

    assert_eq!(
        first.device().registration_id(),
        second.device().registration_id()
    );
    assert_eq!(public_key_of(&first), public_key_of(&second));
}

#[test]
fn two_profiles_have_different_auth_keys() {
    let _lock = exclusive_memory_lock();
    let (first_directory, second_directory) =
        (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());

    let first =
        Profile::open_or_create(&database_path(&first_directory), PASSWORD.as_bytes(), SEED)
            .unwrap();
    let second =
        Profile::open_or_create(&database_path(&second_directory), PASSWORD.as_bytes(), SEED)
            .unwrap();

    assert_ne!(public_key_of(&first), public_key_of(&second));
}

#[test]
fn a_wrong_password_is_refused_and_changes_no_file() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    let key_file = std::fs::read(directory.path().join("profile.db.rootkey")).unwrap();
    let database = std::fs::read(&path).unwrap();

    let error = Profile::open_or_create(&path, b"not the password", SEED)
        .err()
        .unwrap();

    assert!(matches!(
        error,
        ProfileError::Protection(LocalProtectionError::WrongPasswordOrFactor)
    ));
    assert_eq!(
        std::fs::read(directory.path().join("profile.db.rootkey")).unwrap(),
        key_file
    );
    assert_eq!(std::fs::read(&path).unwrap(), database);
}

#[test]
fn an_empty_password_is_refused_before_any_file_is_written() {
    let directory = tempfile::tempdir().unwrap();

    let error = Profile::open_or_create(&database_path(&directory), b"", SEED)
        .err()
        .unwrap();

    assert!(matches!(
        error,
        ProfileError::Password(PasswordError::Empty)
    ));
    assert_eq!(file_names(directory.path()), Vec::<String>::new());
}

#[test]
fn a_password_that_is_not_text_is_refused_before_any_file_is_written() {
    let directory = tempfile::tempdir().unwrap();

    let error = Profile::open_or_create(&database_path(&directory), &[0xff, 0xfe], SEED)
        .err()
        .unwrap();

    assert!(matches!(error, ProfileError::PasswordEncoding));
    assert_eq!(file_names(directory.path()), Vec::<String>::new());
}

#[test]
fn a_seed_that_is_not_canonical_is_refused_before_any_file_is_written() {
    let directory = tempfile::tempdir().unwrap();

    let error = Profile::open_or_create(&database_path(&directory), PASSWORD.as_bytes(), b"SHORT")
        .err()
        .unwrap();

    assert!(matches!(error, ProfileError::Seed(_)));
    assert!(!error.to_string().contains("SHORT"));
    assert_eq!(file_names(directory.path()), Vec::<String>::new());
}

#[test]
fn a_database_file_without_a_key_file_is_refused_and_no_key_file_is_written() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    std::fs::write(&path, b"someone else's file").unwrap();

    let error = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED)
        .err()
        .unwrap();

    assert!(matches!(
        error,
        ProfileError::Store(StoreError::DatabaseFile)
    ));
    assert_eq!(file_names(directory.path()), ["profile.db"]);
}

#[test]
fn neither_the_password_nor_the_seed_is_on_disk() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    Profile::open_or_create(&database_path(&directory), PASSWORD.as_bytes(), SEED).unwrap();

    for name in file_names(directory.path()) {
        let bytes = std::fs::read(directory.path().join(name)).unwrap();
        for secret in [PASSWORD.as_bytes(), SEED] {
            assert!(!bytes.windows(secret.len()).any(|window| window == secret));
        }
    }
}

#[test]
fn a_missing_database_file_is_refused_and_not_silently_recreated() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    std::fs::remove_file(&path).unwrap();

    let error = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED)
        .err()
        .unwrap();

    assert!(matches!(
        error,
        ProfileError::Store(StoreError::DatabaseFile)
    ));
}

const OTHER_SEED: &[u8] = b"0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

#[test]
fn a_profile_refuses_the_seed_of_another_account_without_echoing_it() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let first = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    let registration_id = first.device().registration_id();
    drop(first);

    let error = Profile::open_or_create(&path, PASSWORD.as_bytes(), OTHER_SEED)
        .err()
        .unwrap();

    assert!(matches!(error, ProfileError::AccountMismatch));
    let shown = format!("{error} {error:?}");
    assert!(!shown.contains(std::str::from_utf8(OTHER_SEED).unwrap()));
    assert!(!shown.contains(std::str::from_utf8(SEED).unwrap()));
    assert!(!shown.contains(PASSWORD));
    // The refusal changed nothing: the profile still opens for its account.
    let again = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    assert_eq!(again.device().registration_id(), registration_id);
}

#[test]
fn a_new_profile_can_be_checked_before_the_seed_is_shown() {
    let directory = tempfile::tempdir().unwrap();

    Profile::check_new(&database_path(&directory), PASSWORD.as_bytes()).unwrap();

    assert_eq!(file_names(directory.path()), Vec::<String>::new());
}

#[test]
fn a_new_profile_is_not_checked_over_an_existing_one() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();

    let error = Profile::check_new(&path, PASSWORD.as_bytes())
        .err()
        .unwrap();

    assert!(matches!(error, ProfileError::AlreadyExists));
}

#[test]
fn a_database_file_alone_stops_the_check_of_a_new_profile() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    std::fs::write(&path, b"someone else's file").unwrap();

    let error = Profile::check_new(&path, PASSWORD.as_bytes())
        .err()
        .unwrap();

    assert!(matches!(error, ProfileError::AlreadyExists));
}

#[test]
fn a_password_that_cannot_be_set_stops_the_check_of_a_new_profile() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);

    assert!(matches!(
        Profile::check_new(&path, b"").err().unwrap(),
        ProfileError::Password(PasswordError::Empty)
    ));
    assert!(matches!(
        Profile::check_new(&path, &[0xff, 0xfe]).err().unwrap(),
        ProfileError::PasswordEncoding
    ));
}
