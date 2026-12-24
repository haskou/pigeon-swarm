// SPDX-License-Identifier: AGPL-3.0-only
//! The protection of an open profile comes from the wrap whose tag verified
//! (ADR 0008 section 2.3); the unlock hint is the unauthenticated claim of the
//! key file's header and labels only the unlock screen (section 2.9); a
//! password change refuses a key file that claims another protection.

use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_store::error::{KeyFileError, StoreError};

use super::*;
use crate::error::StoreCause;
use crate::profile::environment::ProfileEnvironment;
use crate::profile::{UnlockHint, UnlockMode};

/// Offset of the wrap's mode byte in the key file: the key file's version, then
/// the wrap's version.
const MODE_OFFSET: usize = 2;
/// Offset of the wrap's kind byte in the key file.
const KIND_OFFSET: usize = 3;
/// The new password of the password-change tests.
const NEW_PASSWORD: &str = "a new long passphrase for the profile";

fn hint_of(path: &Path) -> Result<UnlockHint, ProfileError> {
    Profile::unlock_hint_in(path, &ProfileEnvironment::for_open())
}

fn key_file_bytes(path: &Path) -> Vec<u8> {
    std::fs::read(sibling(path, KEY_FILE)).unwrap()
}

fn write_key_file(path: &Path, bytes: &[u8]) {
    pigeon_test_support::files::write(sibling(path, KEY_FILE), bytes).unwrap();
}

fn is_kind_mismatch(result: &Result<PasswordChanged, ProfileError>) -> bool {
    matches!(
        result,
        Err(ProfileError::Store(StoreCause(StoreError::KeyFile(
            KeyFileError::KindMismatch
        ))))
    )
}

#[test]
fn a_t2_profile_is_password_only_with_a_password_when_created_and_when_opened() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::answering(Availability::Absent));

    let created = create_on(&store, &path).unwrap().protection();
    let opened = open_on(&store, &path).unwrap().protection();

    for protection in [created, opened] {
        assert_eq!(protection.level(), ProtectionLevel::PasswordOnly);
        assert_eq!(protection.mode(), UnlockMode::Password);
    }
}

#[test]
fn a_t1_profile_is_system_login_with_a_password_when_created_and_when_opened() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());

    let created = create_on(&store, &path).unwrap().protection();
    let opened = open_on(&store, &path).unwrap().protection();

    for protection in [created, opened] {
        assert_eq!(protection.level(), ProtectionLevel::SystemLogin);
        assert_eq!(protection.mode(), UnlockMode::Password);
    }
}

#[test]
fn the_unlock_hint_is_the_claim_of_the_key_file_of_each_tier() {
    let directory = tempfile::tempdir().unwrap();
    let t2 = database_path(&directory);
    drop(t2_profile(&t2));
    let t1 = directory.path().join("t1.db");
    let store = CountingKeyStore::new(Script::present());
    drop(create_on(&store, &t1).unwrap());
    let asked = store.calls().len();

    for (path, level) in [
        (&t2, ProtectionLevel::PasswordOnly),
        (&t1, ProtectionLevel::SystemLogin),
    ] {
        let UnlockHint::Claimed(claimed) = hint_of(path).unwrap() else {
            panic!("a key file of the table is claimed");
        };
        assert_eq!(claimed.level(), level);
        assert_eq!(claimed.mode(), UnlockMode::Password);
    }
    assert_eq!(
        store.calls().len(),
        asked,
        "the peek asks the store nothing"
    );
}

/// The kind byte of a T1 key file edited to `0x01`, with a locator of that
/// kind beside it: the hint claims a hardware key, and the unlock fails with
/// the temporary `WrongAdapter` (this build has no hardware adapter), so no
/// profile, and no protection, exists.
#[test]
fn an_edited_kind_byte_gives_a_claim_fails_the_unlock_and_yields_no_protection() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    drop(create_on(&store, &path).unwrap());
    let mut bytes = key_file_bytes(&path);
    assert_eq!(bytes[KIND_OFFSET], T1_KIND);
    bytes[KIND_OFFSET] = 0x01;
    write_key_file(&path, &bytes);
    let mut locator = std::fs::read(sibling(&path, T1_LOCATOR)).unwrap();
    locator[1] = 0x01;
    pigeon_test_support::files::write(sibling(&path, ".locator-01"), &locator).unwrap();

    let UnlockHint::Claimed(claimed) = hint_of(&path).unwrap() else {
        panic!("the edited header still reads");
    };
    assert_eq!(claimed.level(), ProtectionLevel::Hardware);
    assert_eq!(claimed.mode(), UnlockMode::Password);
    let refused = open_on(&store, &path);
    assert!(
        matches!(
            refused,
            Err(ProfileError::Protection(crate::error::ProtectionCause(
                pigeon_crypto::error::LocalProtectionError::Factor(
                    pigeon_crypto::factor::FactorError::Temporary(TemporaryReason::WrongAdapter)
                )
            )))
        ),
        "the unlock is refused as WrongAdapter"
    );
}

/// A kind byte outside the ADR 0008 section 2.8 table: the strict read refuses
/// the key file, so the hint is the neutral state.
#[test]
fn a_kind_outside_the_table_gives_the_unknown_hint() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    drop(t2_profile(&path));
    let mut bytes = key_file_bytes(&path);
    bytes[KIND_OFFSET] = 0x7f;
    write_key_file(&path, &bytes);

    assert_eq!(hint_of(&path).unwrap(), UnlockHint::Unknown);
}

#[test]
fn a_path_without_a_key_file_has_no_hint() {
    let directory = tempfile::tempdir().unwrap();

    let refused = hint_of(&database_path(&directory));

    assert!(matches!(
        refused,
        Err(ProfileError::Store(StoreCause(StoreError::KeyFile(
            KeyFileError::NoProfile
        ))))
    ));
}

/// The level half of the check: a T1 profile whose key file now claims the
/// password-only level (mode and kind edited, same mode of unlock) is refused
/// before the re-wrap derives anything, and the key file stays as it is.
#[test]
fn a_password_change_refuses_a_key_file_that_claims_another_level() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let profile = create_on(&store, &path).unwrap();
    let mut bytes = key_file_bytes(&path);
    bytes[MODE_OFFSET] = 0x03;
    bytes[KIND_OFFSET] = T2_KIND;
    write_key_file(&path, &bytes);

    let refused = with_key_store(&store, || {
        profile.change_password(PASSWORD.as_bytes(), NEW_PASSWORD.as_bytes())
    });

    assert!(is_kind_mismatch(&refused), "{refused:?}");
    assert_eq!(key_file_bytes(&path), bytes);
}

/// The mode half of the check: a T2 profile whose key file now claims the
/// unlock without a password at the same level is refused.
#[test]
fn a_password_change_refuses_a_key_file_that_claims_another_mode() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let profile = t2_profile(&path);
    let stored = key_file_bytes(&path);
    let database_key = &stored[stored.len() - WrappedDatabaseKey::LEN..];
    // Version 1, no password, kind `none`, no flags; salt, nonce and sealed
    // root key of the no-password layout (80 bytes).
    let mut bytes = vec![stored[0], 1, 0x02, T2_KIND, 0];
    bytes.extend_from_slice(&[0x5a; 76]);
    bytes.extend_from_slice(database_key);
    write_key_file(&path, &bytes);

    let refused = profile.change_password(PASSWORD.as_bytes(), NEW_PASSWORD.as_bytes());

    assert!(is_kind_mismatch(&refused), "{refused:?}");
    assert_eq!(key_file_bytes(&path), bytes);
}
