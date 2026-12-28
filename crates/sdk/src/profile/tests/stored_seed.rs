// SPDX-License-Identifier: AGPL-3.0-only
//! The seed a profile keeps: a real `SQLCipher` profile, the
//! production Argon2id, real seeds and real accounts. The sealed record is
//! edited, swapped and removed through the profile's own database handle.

use crate::profile::environment::ProfileEnvironment;
use pigeon_crypto::log_forms;

use super::*;
use pigeon_store::error::IdentityError;

use crate::error::{ProtectionCause, StoreCause};

const SEALED_SEED_RECORD: &str = "seed.sealed.v1";
const ACCOUNT_BINDING_RECORD: &str = "account.id.v1";

fn create(path: &Path, seed: &[u8]) -> Profile {
    Profile::open_or_create(path, PASSWORD.as_bytes(), seed).unwrap()
}

fn open_password_only(path: &Path, password: &[u8]) -> Result<Profile, ProfileError> {
    Profile::open_existing_in(path, password, &ProfileEnvironment::for_open())
}

fn open_with_seed(path: &Path, seed: &[u8]) -> Result<Profile, ProfileError> {
    Profile::open_or_create(path, PASSWORD.as_bytes(), seed)
}

fn sealed_record(profile: &Profile) -> Option<Vec<u8>> {
    profile
        .database
        .get(SEALED_SEED_RECORD)
        .unwrap()
        .map(|record| record.to_vec())
}

fn identity_of(seed: &Seed) -> Vec<u8> {
    seed.identity()
        .unwrap()
        .public_key()
        .unwrap()
        .serialize()
        .to_vec()
}

fn identity_of_account(account: &pigeon_core::account::Account) -> Vec<u8> {
    account
        .identity()
        .unwrap()
        .public_key()
        .unwrap()
        .serialize()
        .to_vec()
}

fn identity_of_bytes(seed: &[u8]) -> Vec<u8> {
    identity_of(&crate::test_support::seed::from_provisioning(seed).unwrap())
}

/// Every run of 8 seed characters: a seed copied in part is still found.
fn holds_a_seed_run(haystack: &[u8], seed: &[u8]) -> bool {
    seed.windows(8)
        .any(|run| haystack.windows(run.len()).any(|window| window == run))
}

#[test]
fn a_profile_reopens_after_a_restart_with_the_password_only() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let made = create(&path, SEED);
    let device_key = public_key_of(&made);
    drop(made);

    let reopened = open_password_only(&path, PASSWORD.as_bytes()).unwrap();

    assert_eq!(public_key_of(&reopened), device_key);
    assert_eq!(
        identity_of_account(&reopened.stored_account().unwrap()),
        identity_of_bytes(SEED)
    );
    let account = reopened.stored_account().unwrap();
    assert_eq!(account.device_id(), reopened.device_id().to_crypto());
}

#[test]
fn a_wrong_password_opens_nothing_and_changes_no_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    drop(create(&path, SEED));
    let key_file = std::fs::read(directory.path().join("profile.db.rootkey")).unwrap();
    let database = std::fs::read(&path).unwrap();

    let error = open_password_only(&path, b"not the password")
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

#[test]
fn a_new_profile_holds_its_sealed_seed_from_its_first_moment() {
    let directory = tempfile::tempdir().unwrap();
    let profile = create(&database_path(&directory), SEED);

    let record = sealed_record(&profile).unwrap();

    // Mutation control M2: the raw record (read past the page encryption) is
    // the 93-byte sealed form, not the seed.
    assert_eq!(record.len(), 93);
    assert!(!holds_a_seed_run(&record, SEED));
}

#[test]
fn a_tampered_sealed_seed_is_refused_by_every_open() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let profile = create(&path, SEED);
    let mut record = sealed_record(&profile).unwrap();
    record[40] ^= 0x01;
    profile.database.put(SEALED_SEED_RECORD, &record).unwrap();
    drop(profile);

    let password_only = open_password_only(&path, PASSWORD.as_bytes())
        .err()
        .unwrap();
    let with_seed = open_with_seed(&path, SEED).err().unwrap();

    for error in [password_only, with_seed] {
        assert!(
            matches!(
                error,
                ProfileError::Protection(ProtectionCause(
                    LocalProtectionError::WrongPasswordOrFactor
                ))
            ),
            "{error:?}"
        );
    }
}

#[test]
fn a_sealed_seed_swapped_in_from_another_profile_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let other_path = directory.path().join("other.db");
    // The same account on both profiles: only the root key tells them apart.
    let other = create(&other_path, SEED);
    let foreign = sealed_record(&other).unwrap();
    drop(other);
    let profile = create(&path, SEED);
    profile.database.put(SEALED_SEED_RECORD, &foreign).unwrap();
    drop(profile);

    let error = open_password_only(&path, PASSWORD.as_bytes())
        .err()
        .unwrap();

    assert!(matches!(
        error,
        ProfileError::Protection(ProtectionCause(LocalProtectionError::WrongPasswordOrFactor))
    ));
}

/// Both opens of `path` (password only, then with the seed) refuse it with
/// [`ProfileError::RecordMissing`], and the database file is the same bytes
/// afterwards.
fn assert_refused_by_both_opens_and_left_unchanged(path: &Path) {
    let before = std::fs::read(path).unwrap();

    let password_only = open_password_only(path, PASSWORD.as_bytes()).err().unwrap();
    let with_seed = open_with_seed(path, SEED).err().unwrap();

    assert!(matches!(password_only, ProfileError::RecordMissing));
    assert!(matches!(with_seed, ProfileError::RecordMissing));
    assert_eq!(std::fs::read(path).unwrap(), before);
}

#[test]
fn a_profile_without_its_sealed_seed_is_refused_and_left_unchanged() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let profile = create(&path, SEED);
    profile.database.delete(SEALED_SEED_RECORD).unwrap();
    drop(profile);

    assert_refused_by_both_opens_and_left_unchanged(&path);
}

#[test]
fn a_profile_without_its_account_binding_is_refused_and_left_unchanged() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let profile = create(&path, SEED);
    profile.database.delete(ACCOUNT_BINDING_RECORD).unwrap();
    drop(profile);

    assert_refused_by_both_opens_and_left_unchanged(&path);
}

#[test]
fn a_profile_that_holds_its_records_opens_with_both_opens() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    drop(create(&path, SEED));

    let password_only = open_password_only(&path, PASSWORD.as_bytes()).unwrap();
    drop(password_only);
    let with_seed = open_with_seed(&path, SEED).unwrap();

    assert_eq!(
        sealed_record(&with_seed).map(|record| record.len()),
        Some(93)
    );
}

#[test]
fn a_seed_of_another_account_neither_opens_nor_replaces_the_sealed_seed() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let profile = create(&path, SEED);
    let record = sealed_record(&profile).unwrap();
    drop(profile);

    let error = open_with_seed(&path, OTHER_SEED).err().unwrap();

    assert!(matches!(error, ProfileError::AccountMismatch));
    let reopened = open_password_only(&path, PASSWORD.as_bytes()).unwrap();
    assert_eq!(sealed_record(&reopened).unwrap(), record);
}

#[test]
fn the_account_of_a_caller_seed_must_be_the_bound_one() {
    let directory = tempfile::tempdir().unwrap();
    let profile = create(&database_path(&directory), SEED);

    let error = profile.account(OTHER_SEED).err().unwrap();

    assert!(matches!(
        error,
        crate::error::SdkError::Store(StoreCause(StoreError::Identity(
            IdentityError::AccountMismatch
        )))
    ));
    assert!(profile.account(SEED).is_ok());
}

#[test]
fn a_recovery_profile_holds_its_sealed_seed_and_opens_it() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let seed = crate::test_support::seed::from_provisioning(SEED).unwrap();
    let profile = {
        Profile::create_with_seed_as_device(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            DeviceId::new(2).unwrap(),
            &crate::profile::environment::ProfileEnvironment::for_open(),
        )
        .unwrap()
    };

    assert_eq!(sealed_record(&profile).map(|record| record.len()), Some(93));
    assert_eq!(
        identity_of_account(&profile.stored_account().unwrap()),
        identity_of_bytes(SEED)
    );
    drop(profile);
    // No list was kept yet, so only the recovery opens it.
    let reopened = Profile::open_unconfirmed_with_seed(
        &path,
        PASSWORD.as_bytes(),
        &seed,
        &ProfileEnvironment::for_open(),
    )
    .unwrap();
    assert_eq!(reopened.device_id().get(), 2);
}

/// The canary: through creation, a password-only open, a wrong
/// password and a tampered record, no run of the seed's bytes is
/// in any log line, error text or file of the profile directory (the database
/// is read raw, as `SQLCipher` pages: the seed is only inside them, sealed).
#[test]
fn the_seed_appears_in_no_log_error_or_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let capture = Capture::install();
    let errors = {
        let profile = create(&path, SEED);
        let mut record = sealed_record(&profile).unwrap();
        drop(profile);
        let wrong = open_password_only(&path, b"not the password")
            .err()
            .unwrap();
        let reopened = open_password_only(&path, PASSWORD.as_bytes()).unwrap();
        record[50] ^= 0x01;
        reopened.database.put(SEALED_SEED_RECORD, &record).unwrap();
        drop(reopened);
        let tampered = open_password_only(&path, PASSWORD.as_bytes())
            .err()
            .unwrap();
        let mismatch = open_with_seed(&path, OTHER_SEED).err().unwrap();
        [wrong, tampered, mismatch]
    };

    let watched = [
        Watched::text("seed", std::str::from_utf8(SEED).unwrap()),
        Watched::text("other seed", std::str::from_utf8(OTHER_SEED).unwrap()),
        Watched::text("password", PASSWORD),
    ];
    for error in &errors {
        let shown = format!("{error} {error:?}");
        assert!(!holds_a_seed_run(shown.as_bytes(), SEED), "{shown}");
        assert!(!holds_a_seed_run(shown.as_bytes(), OTHER_SEED), "{shown}");
        log_forms::assert_no_leaks(&shown, &watched);
    }
    capture.assert_prints_none_of(&watched);
    for entry in capture.entries() {
        assert!(
            !holds_a_seed_run(entry.text.as_bytes(), SEED),
            "{}",
            entry.text
        );
    }
    for entry in std::fs::read_dir(directory.path()).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        assert!(!holds_a_seed_run(&bytes, SEED));
    }
}
