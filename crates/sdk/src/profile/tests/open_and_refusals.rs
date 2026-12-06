// SPDX-License-Identifier: AGPL-3.0-only
//! Creating and reopening a profile, and what it refuses before it writes a file.

use super::*;
use crate::error::{PasswordCause, ProtectionCause, StoreCause};
use crate::identifiers::DeviceAuthPublicKey as SdkDeviceAuthPublicKey;
use crate::profile::environment::ProfileEnvironment;

#[test]
fn a_new_profile_is_a_database_and_its_key_file() {
    let directory = tempfile::tempdir().unwrap();

    Profile::open_or_create(&database_path(&directory), PASSWORD.as_bytes(), SEED).unwrap();

    assert_eq!(
        file_names(directory.path()),
        ["profile.db", "profile.db.rootkey"]
    );
}

/// The public getter that front ends use is the public half of the device
/// signing key, and another profile has another one. Kills: a getter that
/// returns another key, or the same key for every profile.
#[test]
fn the_public_key_of_a_profile_is_the_public_half_of_its_device_key() {
    let directory = tempfile::tempdir().unwrap();
    let other_directory = tempfile::tempdir().unwrap();
    let profile =
        Profile::open_or_create(&database_path(&directory), PASSWORD.as_bytes(), SEED).unwrap();
    let other =
        Profile::open_or_create(&database_path(&other_directory), PASSWORD.as_bytes(), SEED)
            .unwrap();

    let key = profile.device_public_key().unwrap();

    assert_eq!(
        key,
        SdkDeviceAuthPublicKey::from_crypto(profile.device_key_for_test().public_key().unwrap())
    );
    assert_ne!(key, other.device_public_key().unwrap());
}

#[test]
fn reopening_gives_the_same_registration_id_and_auth_key() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);

    let first = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    let (first_registration_id, first_key) =
        (first.signer().registration_id(), public_key_of(&first));
    drop(first);
    let second = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();

    assert_eq!(first_registration_id, second.signer().registration_id());
    assert_eq!(first_key, public_key_of(&second));
}

#[test]
fn two_profiles_have_different_auth_keys() {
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
        ProfileError::Protection(ProtectionCause(LocalProtectionError::WrongPasswordOrFactor))
    ));
    assert_eq!(
        std::fs::read(directory.path().join("profile.db.rootkey")).unwrap(),
        key_file
    );
    assert_eq!(std::fs::read(&path).unwrap(), database);
}

/// A password that cannot be a password is refused before the profile writes
/// its first file.
#[test]
fn a_password_that_cannot_be_used_is_refused_before_any_file_is_written() {
    type Refusal = fn(&ProfileError) -> bool;
    let cases: [(&str, &[u8], Refusal); 2] = [
        (
            "an_empty_password_is_refused_before_any_file_is_written",
            b"",
            |error| {
                matches!(
                    error,
                    ProfileError::Password(PasswordCause(PasswordError::Empty))
                )
            },
        ),
        (
            "a_password_that_is_not_text_is_refused_before_any_file_is_written",
            &[0xff, 0xfe],
            |error| matches!(error, ProfileError::PasswordEncoding),
        ),
    ];
    for (case, password, is_expected) in cases {
        let directory = tempfile::tempdir().unwrap();

        let error = Profile::open_or_create(&database_path(&directory), password, SEED)
            .err()
            .unwrap();

        assert!(is_expected(&error), "{case}: {error:?}");
        assert_eq!(file_names(directory.path()), Vec::<String>::new(), "{case}");
    }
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
    test_files::write(&path, b"someone else's file").unwrap();

    let error = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED)
        .err()
        .unwrap();

    assert!(matches!(
        error,
        ProfileError::Store(StoreCause(StoreError::StorageMissingOrPresent))
    ));
    assert_eq!(file_names(directory.path()), ["profile.db"]);
}

#[test]
fn neither_the_password_nor_the_seed_is_on_disk() {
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
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    test_files::remove_file(&path).unwrap();

    let error = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED)
        .err()
        .unwrap();

    assert!(matches!(
        error,
        ProfileError::Store(StoreCause(StoreError::StorageMissingOrPresent))
    ));
}

#[test]
fn a_profile_refuses_the_seed_of_another_account_without_echoing_it() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let first = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    let registration_id = first.signer().registration_id();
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
    assert_eq!(again.signer().registration_id(), registration_id);
}

#[test]
fn a_new_profile_can_be_checked_before_the_seed_is_shown() {
    let directory = tempfile::tempdir().unwrap();

    Profile::check_new_in(
        &database_path(&directory),
        PASSWORD.as_bytes(),
        &ProfileEnvironment::for_open(),
    )
    .unwrap();

    assert_eq!(file_names(directory.path()), Vec::<String>::new());
}

#[test]
fn a_new_profile_is_not_checked_over_an_existing_one() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();

    let error = Profile::check_new_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open())
        .err()
        .unwrap();

    assert!(matches!(error, ProfileError::AlreadyExists));
}

#[test]
fn a_database_file_alone_stops_the_check_of_a_new_profile() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    test_files::write(&path, b"someone else's file").unwrap();

    let error = Profile::check_new_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open())
        .err()
        .unwrap();

    assert!(matches!(error, ProfileError::AlreadyExists));
}

/// The directory is judged before any file at the path is read: a directory
/// others may write, holding a database file, is refused for its directory,
/// where the check used to read the files first and answer `AlreadyExists`.
#[test]
fn a_directory_others_may_write_stops_the_check_before_any_file_is_read() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    test_files::write(&path, b"someone else's file").unwrap();
    if !pigeon_platform::data_dir::set_permission_bits(directory.path(), 0o777).unwrap() {
        return;
    }

    let checked =
        Profile::check_new_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open());

    pigeon_platform::data_dir::set_permission_bits(directory.path(), 0o700).unwrap();
    assert!(
        matches!(
            checked,
            Err(ProfileError::Store(crate::error::StoreCause(
                pigeon_store::error::StoreError::Io(io::ErrorKind::PermissionDenied)
            )))
        ),
        "{checked:?}"
    );
}

#[test]
fn a_password_that_cannot_be_set_stops_the_check_of_a_new_profile() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);

    assert!(matches!(
        Profile::check_new_in(&path, b"", &ProfileEnvironment::for_open())
            .err()
            .unwrap(),
        ProfileError::Password(PasswordCause(PasswordError::Empty))
    ));
    assert!(matches!(
        Profile::check_new_in(&path, &[0xff, 0xfe], &ProfileEnvironment::for_open())
            .err()
            .unwrap(),
        ProfileError::PasswordEncoding
    ));
}
