// SPDX-License-Identifier: AGPL-3.0-only
//! The password confirmation of linking and revoking (spec section 3.2, card
//! PS-401): a real profile, the production Argon2id, and the check that the only
//! way to a [`UserAuthorization`] is the password typed again.

use super::*;
use crate::kdf_slots::exclusive_memory_lock;
use crate::test_files;

fn created(directory: &tempfile::TempDir, seed: &[u8]) -> Profile {
    let _lock = exclusive_memory_lock();
    Profile::open_or_create(&database_path(directory), PASSWORD.as_bytes(), seed).unwrap()
}

fn authorize(profile: &Profile, password: &[u8]) -> Result<UserAuthorization, ProfileError> {
    let _lock = exclusive_memory_lock();
    profile.authorize(password)
}

#[test]
fn the_right_password_gives_an_authorization_for_this_account_and_device() {
    let directory = tempfile::tempdir().unwrap();
    let profile = created(&directory, SEED);

    let authorization = authorize(&profile, PASSWORD.as_bytes()).unwrap();

    assert_eq!(authorization.method(), AuthorizationMethod::Password);
    let account = profile.stored_account().unwrap();
    assert!(authorization.spend_for(&account).is_ok());
}

#[test]
fn a_wrong_password_gives_no_authorization_while_the_profile_is_open() {
    let directory = tempfile::tempdir().unwrap();
    let profile = created(&directory, SEED);

    let refused = authorize(&profile, b"not the password").err().unwrap();

    assert!(matches!(
        refused,
        ProfileError::Protection(LocalProtectionError::WrongPasswordOrFactor)
    ));
}

#[test]
fn a_password_that_cannot_be_used_is_refused_before_any_derivation() {
    let directory = tempfile::tempdir().unwrap();
    let profile = created(&directory, SEED);

    let empty = profile.authorize(b"").err().unwrap();
    let not_text = profile.authorize(&[0xff, 0xfe]).err().unwrap();

    assert!(matches!(empty, ProfileError::Password(_)));
    assert!(matches!(not_text, ProfileError::PasswordEncoding));
}

#[test]
fn an_authorization_of_one_profile_does_not_serve_the_account_of_another() {
    let (first_directory, second_directory) =
        (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let first = created(&first_directory, SEED);
    let second = created(&second_directory, OTHER_SEED);

    let authorization = authorize(&first, PASSWORD.as_bytes()).unwrap();

    let account_of_second = second.stored_account().unwrap();
    assert!(matches!(
        authorization.spend_for(&account_of_second),
        Err(AuthorizationError::ForAnotherDevice)
    ));
}

#[test]
fn a_confirmation_rewrites_neither_the_key_file_nor_the_database() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let profile = created(&directory, SEED);
    let key_file_path = directory.path().join("profile.db.rootkey");
    let key_file = std::fs::read(&key_file_path).unwrap();
    let database = std::fs::read(&path).unwrap();

    drop(authorize(&profile, PASSWORD.as_bytes()).unwrap());

    assert_eq!(std::fs::read(&key_file_path).unwrap(), key_file);
    assert_eq!(std::fs::read(&path).unwrap(), database);
}

#[test]
fn a_key_file_of_another_profile_gives_no_authorization_for_this_one() {
    // Whoever can write to the profile folder can put another profile's key
    // file at its path. That profile's own password opens it, but its root key
    // does not open the seed sealed in this profile: no authorization for this
    // profile's account, which the next send would give the seed to.
    let (own_directory, other_directory) =
        (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let own = created(&own_directory, SEED);
    let other_password = b"the password of the other profile";
    {
        let _lock = exclusive_memory_lock();
        Profile::open_or_create(&database_path(&other_directory), other_password, OTHER_SEED)
            .unwrap();
    }
    test_files::copy(
        other_directory.path().join("profile.db.rootkey"),
        own_directory.path().join("profile.db.rootkey"),
    )
    .unwrap();

    let refused = authorize(&own, other_password).err().unwrap();

    assert!(matches!(
        refused,
        ProfileError::Protection(LocalProtectionError::WrongPasswordOrFactor)
    ));
}
