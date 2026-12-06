// SPDX-License-Identifier: AGPL-3.0-only
//! The change of the local password through `Profile::change_password` (flow
//! F05): the dispatch by the kind of the key file, the proof of the current
//! password and factor, and the guarantee that a failure writes nothing and
//! removes nothing.
//!
//! Real files under a real profile lock, the real Argon2id, HKDF and wraps; the
//! T1 store is the counting store of `test_environment`, installed on the thread
//! of the test. A file-system double is used only to fail the one write.

use crate::profile::environment::ProfileEnvironment;
use crate::profile::environment::kdf_cost_of_this_build;
use std::path::Path;

use pigeon_crypto::{
    error::{LocalProtectionError, PasswordError},
    password::Password,
};
use pigeon_platform::keystore::{Availability, FactorSourceError, KeyLossReason, TemporaryReason};
use pigeon_store::error::StoreError;
use pigeon_store::key_files::{KeyFile, KeyFiles, PlatformFiles};

use crate::error::{PasswordCause, ProtectionCause, StoreCause};

use super::super::{
    key_protection::{KeyStoreClass, PasswordChange, rewrap_root_key},
    test_environment::{CountingKeyStore, Script, StoreCall, with_key_store},
};
use super::helpers::kind_on_disk;
use super::*;
use crate::test_files::sibling;

const NEW_PASSWORD: &str = "a different long passphrase 42";
const T1_KIND: u8 = 0x10;
const T2_KIND: u8 = 0x20;

const LOCKED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::StoreLocked);

// ---- helpers ---------------------------------------------------------------------

/// The suffix of the key file beside the database (ADR 0008 section 2.10).
const KEY_FILE: &str = ".rootkey";
/// The suffix of the T1 locator, `<db>.locator-10`.
const T1_LOCATOR: &str = ".locator-10";

/// A T2 profile: the unit store answers `Absent`.
fn t2_profile(path: &Path) -> Profile {
    let absent = CountingKeyStore::new(Script::answering(Availability::Absent));
    with_key_store(&absent, || {
        Profile::open_or_create(path, PASSWORD.as_bytes(), SEED)
    })
    .unwrap()
}

/// A T1 profile on an answering store, and the store.
fn t1_profile(path: &Path) -> (Profile, CountingKeyStore) {
    let store = CountingKeyStore::new(Script::present());
    let profile = with_key_store(&store, || {
        Profile::open_or_create(path, PASSWORD.as_bytes(), SEED)
    })
    .unwrap();
    (profile, store)
}

fn change_on(
    store: &CountingKeyStore,
    profile: &mut Profile,
    current: &str,
    new: &str,
) -> Result<(), ProfileError> {
    with_key_store(store, || {
        profile.change_password(current.as_bytes(), new.as_bytes())
    })
}

fn open_with(
    store: &CountingKeyStore,
    path: &Path,
    password: &str,
) -> Result<Profile, ProfileError> {
    with_key_store(store, || {
        Profile::open_existing_in(path, password.as_bytes(), &ProfileEnvironment::for_open())
    })
}

fn is_raw_output(call: &StoreCall) -> bool {
    matches!(call, StoreCall::RawOutput(_))
}

fn is_create(call: &StoreCall) -> bool {
    matches!(call, StoreCall::Create(_))
}

fn is_remove(call: &StoreCall) -> bool {
    matches!(call, StoreCall::Remove(_))
}

fn is_wrong_password_or_factor(result: &Result<Profile, ProfileError>) -> bool {
    matches!(
        result,
        Err(ProfileError::Protection(ProtectionCause(
            LocalProtectionError::WrongPasswordOrFactor
        )))
    )
}

// ---- T2 --------------------------------------------------------------------------

#[test]
fn a_changed_password_opens_the_profile_with_the_new_password() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let mut profile = t2_profile(&path);
    let first_key = public_key_of(&profile);

    profile
        .change_password(PASSWORD.as_bytes(), NEW_PASSWORD.as_bytes())
        .unwrap();
    drop(profile);
    let reopened = Profile::open_existing_in(
        &path,
        NEW_PASSWORD.as_bytes(),
        &ProfileEnvironment::for_open(),
    )
    .unwrap();

    assert_eq!(
        public_key_of(&reopened),
        first_key,
        "the root key does not change, so the device state opens"
    );
    assert_eq!(kind_on_disk(&path), T2_KIND);
}

#[test]
fn a_changed_password_refuses_the_old_password() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let mut profile = t2_profile(&path);

    profile
        .change_password(PASSWORD.as_bytes(), NEW_PASSWORD.as_bytes())
        .unwrap();
    drop(profile);

    let refused =
        Profile::open_existing_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open());
    assert!(is_wrong_password_or_factor(&refused));
}

/// A change that is refused for its current password or its new password
/// writes nothing, and where the current password is the one that failed the
/// old password still opens the profile.
#[test]
fn a_refused_change_changes_nothing() {
    /// One refused change: what it passes, what refuses it, and whether the
    /// old password still opens the profile afterwards.
    struct Case {
        name: &'static str,
        current: &'static [u8],
        new: &'static [u8],
        is_expected: fn(&ProfileError) -> bool,
        still_opens: bool,
    }
    let cases = [
        Case {
            name: "a_wrong_current_password_changes_nothing",
            current: b"not the password",
            new: NEW_PASSWORD.as_bytes(),
            is_expected: |error| {
                matches!(
                    error,
                    ProfileError::Protection(ProtectionCause(
                        LocalProtectionError::WrongPasswordOrFactor
                    ))
                )
            },
            still_opens: true,
        },
        Case {
            name: "a_new_password_that_cannot_be_set_changes_nothing",
            current: PASSWORD.as_bytes(),
            new: b"",
            is_expected: |error| {
                matches!(
                    error,
                    ProfileError::Password(PasswordCause(PasswordError::Empty))
                )
            },
            still_opens: false,
        },
        Case {
            name: "a_new_password_that_is_not_utf8_changes_nothing",
            current: PASSWORD.as_bytes(),
            new: &[0xff, 0xfe],
            is_expected: |error| matches!(error, ProfileError::PasswordEncoding),
            still_opens: false,
        },
        Case {
            name: "a_current_password_that_is_not_utf8_changes_nothing",
            current: &[0xff, 0xfe],
            new: NEW_PASSWORD.as_bytes(),
            is_expected: |error| matches!(error, ProfileError::PasswordEncoding),
            still_opens: true,
        },
    ];
    for Case {
        name: case,
        current,
        new,
        is_expected,
        still_opens,
    } in cases
    {
        let directory = tempfile::tempdir().unwrap();
        let path = database_path(&directory);
        let mut profile = t2_profile(&path);
        let before = files_of(directory.path());

        let refused = profile.change_password(current, new);

        assert!(
            refused.as_ref().err().is_some_and(is_expected),
            "{case}: {:?}",
            refused.err()
        );
        assert_eq!(files_of(directory.path()), before, "{case}");
        if still_opens {
            drop(profile);
            assert!(
                Profile::open_existing_in(
                    &path,
                    PASSWORD.as_bytes(),
                    &ProfileEnvironment::for_open()
                )
                .is_ok(),
                "{case}: the old password still opens the profile"
            );
        }
    }
}

#[test]
fn a_failed_key_file_write_keeps_the_old_password_valid() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let mut profile = t2_profile(&path);
    let before = files_of(directory.path());
    let failing = Forwarding(WritesFail::new(true));

    let failed = profile.change_password_in(
        PASSWORD.as_bytes(),
        NEW_PASSWORD.as_bytes(),
        &failing,
        &Environment::without_raise(),
    );

    assert!(
        matches!(
            failed,
            Err(ProfileError::Store(StoreCause(StoreError::Io(
                std::io::ErrorKind::Other
            ))))
        ),
        "{failed:?}"
    );
    assert_eq!(files_of(directory.path()), before);
    drop(profile);
    assert!(
        Profile::open_existing_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open())
            .is_ok()
    );
    assert!(is_wrong_password_or_factor(&Profile::open_existing_in(
        &path,
        NEW_PASSWORD.as_bytes(),
        &ProfileEnvironment::for_open()
    )));
}

// ---- T1 --------------------------------------------------------------------------

#[test]
fn a_t1_profile_changes_its_password_with_the_factor_and_keeps_item_and_locator() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let (mut profile, store) = t1_profile(&path);
    assert_eq!(kind_on_disk(&path), T1_KIND);
    let locator_before = std::fs::read(sibling(&path, T1_LOCATOR)).unwrap();
    let key_file_before = std::fs::read(sibling(&path, KEY_FILE)).unwrap();
    let items_before = store.item_names();
    let reads_before = store.count(is_raw_output);

    change_on(&store, &mut profile, PASSWORD, NEW_PASSWORD).unwrap();

    assert_eq!(kind_on_disk(&path), T1_KIND, "the tier does not change");
    assert_eq!(
        std::fs::read(sibling(&path, T1_LOCATOR)).unwrap(),
        locator_before,
        "the locator is byte for byte the one it was"
    );
    assert_ne!(
        std::fs::read(sibling(&path, KEY_FILE)).unwrap(),
        key_file_before,
        "the wrap is a new one"
    );
    assert_eq!(store.item_names(), items_before, "one item, the same one");
    assert_eq!(store.count(is_create), 1, "nothing is stored again");
    assert_eq!(store.count(is_remove), 0, "nothing is removed");
    assert_eq!(
        store.count(is_raw_output),
        reads_before + 1,
        "the factor is read once, to prove it and to re-wrap under it"
    );
}

#[test]
fn a_t1_profile_opens_with_the_new_password_and_refuses_the_old_one() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let (mut profile, store) = t1_profile(&path);
    let first_key = public_key_of(&profile);
    change_on(&store, &mut profile, PASSWORD, NEW_PASSWORD).unwrap();
    drop(profile);

    let reopened = open_with(&store, &path, NEW_PASSWORD).unwrap();
    assert_eq!(public_key_of(&reopened), first_key);
    drop(reopened);
    assert!(is_wrong_password_or_factor(&open_with(
        &store, &path, PASSWORD
    )));
}

#[test]
fn a_t1_change_with_a_wrong_password_changes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let (mut profile, store) = t1_profile(&path);
    let before = files_of(directory.path());

    let refused = change_on(&store, &mut profile, "not the password", NEW_PASSWORD);

    assert!(matches!(
        refused,
        Err(ProfileError::Protection(ProtectionCause(
            LocalProtectionError::WrongPasswordOrFactor
        )))
    ));
    assert_eq!(files_of(directory.path()), before);
    assert_eq!(store.count(is_remove), 0);
}

#[test]
fn a_t1_change_with_a_wrong_factor_changes_nothing_and_is_one_error_with_a_wrong_password() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let (mut profile, store) = t1_profile(&path);
    let name = store.item_names().remove(0);
    store.overwrite_item(&name, [0x5a; 32]);
    let before = files_of(directory.path());

    let refused = change_on(&store, &mut profile, PASSWORD, NEW_PASSWORD);

    assert!(matches!(
        refused,
        Err(ProfileError::Protection(ProtectionCause(
            LocalProtectionError::WrongPasswordOrFactor
        )))
    ));
    assert_eq!(files_of(directory.path()), before);
    assert_eq!(store.count(is_remove), 0);
}

#[test]
fn a_temporary_store_at_a_change_writes_nothing_removes_nothing_and_says_retry() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let (mut profile, store) = t1_profile(&path);
    let before = files_of(directory.path());
    let mut locked = Script::present();
    locked.read_back = Some(LOCKED);
    store.set_script(locked);

    let refused = change_on(&store, &mut profile, PASSWORD, NEW_PASSWORD).unwrap_err();

    assert_eq!(refused.key_store_class(), Some(KeyStoreClass::Temporary));
    assert_eq!(files_of(directory.path()), before);
    assert_eq!(store.count(is_remove), 0);
}

#[test]
fn a_missing_item_at_a_change_is_key_loss_and_deletes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let (mut profile, store) = t1_profile(&path);
    let before = files_of(directory.path());
    let mut lost = Script::present();
    lost.read_back = Some(FactorSourceError::KeyLost(KeyLossReason::KeyMissing));
    store.set_script(lost);

    let refused = change_on(&store, &mut profile, PASSWORD, NEW_PASSWORD).unwrap_err();

    assert_eq!(refused.key_store_class(), Some(KeyStoreClass::KeyLost));
    assert_eq!(files_of(directory.path()), before);
    assert_eq!(store.count(is_remove), 0);
}

#[test]
fn a_new_password_that_cannot_be_set_asks_the_store_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let (mut profile, store) = t1_profile(&path);
    let calls_before = store.calls();

    let refused = change_on(&store, &mut profile, PASSWORD, "");

    assert!(matches!(
        refused,
        Err(ProfileError::Password(PasswordCause(PasswordError::Empty)))
    ));
    assert_eq!(store.calls(), calls_before);
}

#[test]
fn a_t1_current_password_that_is_not_utf8_asks_the_store_nothing_and_changes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let (mut profile, store) = t1_profile(&path);
    let before = files_of(directory.path());
    let calls_before = store.calls();

    let refused = with_key_store(&store, || {
        profile.change_password(&[0xff, 0xfe], NEW_PASSWORD.as_bytes())
    });

    assert!(matches!(refused, Err(ProfileError::PasswordEncoding)));
    assert_eq!(files_of(directory.path()), before);
    assert_eq!(store.calls(), calls_before);
}

// ---- the dispatch ----------------------------------------------------------------

/// The key file and locator of a T1 profile at `path`, for the dispatch tests
/// that call the re-wrap without any file write.
fn key_file_and_locator_of(path: &Path) -> (KeyFile, Option<pigeon_store::key_files::Locator>) {
    KeyFiles::with_kdf_cost(path, &PlatformFiles, kdf_cost_of_this_build())
        .unwrap()
        .read_for_unlock()
        .unwrap()
}

fn passwords() -> (Password, Password) {
    (
        Password::for_unlock(PASSWORD).unwrap(),
        Password::for_set(NEW_PASSWORD).unwrap(),
    )
}

#[test]
fn a_t1_key_file_without_its_locator_is_key_loss_and_asks_the_store_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let (profile, store) = t1_profile(&path);
    drop(profile);
    let (key_file, _locator) = key_file_and_locator_of(&path);
    let calls_before = store.calls();
    let (current, new) = passwords();

    let refused = with_key_store(&store, || {
        rewrap_root_key(
            &key_file,
            None,
            &PasswordChange {
                current: &current,
                new: &new,
            },
            &Environment::without_raise(),
        )
    })
    .err()
    .unwrap();

    assert_eq!(refused.key_store_class(), Some(KeyStoreClass::KeyLost));
    assert_eq!(store.calls(), calls_before);
}

#[test]
fn a_wrap_of_another_kind_is_wrong_adapter_and_the_store_is_asked_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    drop(t2_profile(&path));
    let (mut key_file, _) = key_file_and_locator_of(&path);
    let (hardware_wrap, _) = super::key_file_lock::hardware_wrap_and_locator();
    key_file.root_key = hardware_wrap;
    let store = CountingKeyStore::new(Script::present());
    let (current, new) = passwords();

    let refused = with_key_store(&store, || {
        rewrap_root_key(
            &key_file,
            None,
            &PasswordChange {
                current: &current,
                new: &new,
            },
            &Environment::without_raise(),
        )
    })
    .err()
    .unwrap();

    assert!(matches!(
        refused,
        ProfileError::Protection(ProtectionCause(LocalProtectionError::Factor(
            pigeon_crypto::factor::FactorError::Temporary(TemporaryReason::WrongAdapter)
        )))
    ));
    assert_eq!(store.calls(), Vec::<StoreCall>::new());
}
