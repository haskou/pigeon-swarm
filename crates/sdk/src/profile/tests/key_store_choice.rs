// SPDX-License-Identifier: AGPL-3.0-only
//! The key store of a profile that a test makes: `test_cost()` and
//! `without_key_store()` give none, `with_real_key_store()` gives the store of
//! the target back, and a profile keeps the choice until its deletion (ADR 0008
//! section 2.13 rule (a)).
//!
//! The store of the target is the counting store of `test_environment`, so each
//! call that would reach the credential store of a user is counted here.

use super::*;
use crate::profile::{
    devices::own_exit::OwnExitError,
    environment::ProfileEnvironment,
    key_protection::ProtectionLevel,
    test_environment::{CountingKeyStore, Script, StoreCall, with_key_store},
};

const NEW_PASSWORD: &[u8] = b"another password for the key store choice tests";

/// The one T1 item of these tests.
const ITEM: u64 = 7;

/// A new profile at `path` in `environment`.
fn made_in(path: &Path, environment: &ProfileEnvironment) -> Profile {
    Profile::open_or_create_in(path, PASSWORD.as_bytes(), SEED, environment).unwrap()
}

/// The locator of a T1 item beside the database at `path`.
fn t1_locator(path: &Path) -> PathBuf {
    crate::test_files::sibling(path, ".locator-10")
}

#[test]
fn a_test_cost_profile_asks_the_key_store_nothing_in_its_whole_life() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());

    let level = with_key_store(&store, || {
        drop(made_in(&path, &ProfileEnvironment::for_open().test_cost()));
        let profile = Profile::open_existing_in(
            &path,
            PASSWORD.as_bytes(),
            &ProfileEnvironment::for_open().test_cost(),
        )
        .unwrap();
        let answer = profile
            .change_password(PASSWORD.as_bytes(), NEW_PASSWORD)
            .unwrap();
        assert_eq!(answer, PasswordChanged::Changed);
        let _authorized = profile.authorize(NEW_PASSWORD).unwrap();
        profile.protection().level()
    });

    assert_eq!(store.calls(), Vec::<StoreCall>::new());
    assert_eq!(level, ProtectionLevel::PasswordOnly);
}

#[test]
fn a_profile_made_without_a_key_store_asks_the_store_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());

    let profile = with_key_store(&store, || {
        made_in(&path, &ProfileEnvironment::for_open().without_key_store())
    });

    assert_eq!(store.calls(), Vec::<StoreCall>::new());
    assert_eq!(profile.protection().level(), ProtectionLevel::PasswordOnly);
}

/// The control of the two tests above, and the deletion: the profile of the
/// store of the target removes its item from that store.
#[test]
fn a_profile_of_the_real_key_store_removes_its_item_when_it_is_deleted() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());

    with_key_store(&store, || {
        let environment = ProfileEnvironment::for_open()
            .test_cost()
            .with_real_key_store();
        let profile = made_in(&path, &environment);
        assert_eq!(profile.protection().level(), ProtectionLevel::SystemLogin);
        let [name] = store.item_names().try_into().unwrap();
        let authorization = profile.authorize(PASSWORD.as_bytes()).unwrap();

        profile.delete_this_device_profile(authorization).unwrap();

        assert_eq!(
            store.count(|call| *call == StoreCall::Remove(name.clone())),
            1
        );
    });

    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
    assert!(!path.exists(), "the database is gone");
}

/// The removal of a never-signed profile uses the key store that the profile was made with: its
/// item goes from that store, once.
#[test]
fn a_never_signed_profile_of_the_real_key_store_removes_its_item() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());

    with_key_store(&store, || {
        let environment = ProfileEnvironment::for_open()
            .test_cost()
            .with_real_key_store();
        let profile = made_in(&path, &environment);
        assert_eq!(profile.protection().level(), ProtectionLevel::SystemLogin);
        let [name] = store.item_names().try_into().unwrap();

        let removed = profile.remove_never_signed();

        assert!(
            matches!(removed, Ok(ProfileRemoved::Complete)),
            "{removed:?}"
        );
        assert_eq!(
            store.count(|call| *call == StoreCall::Remove(name.clone())),
            1
        );
    });

    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
    assert!(!path.exists(), "the database is gone");
}

#[test]
fn deleting_a_test_cost_profile_asks_the_key_store_nothing_and_keeps_a_named_item() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());

    let kept = with_key_store(&store, || {
        let profile = made_in(&path, &ProfileEnvironment::for_open().test_cost());
        let authorization = profile.authorize(PASSWORD.as_bytes()).unwrap();
        files::write(
            t1_locator(&path),
            [&[1, 0x10][..], &CountingKeyStore::name(ITEM)].concat(),
        )
        .unwrap();
        profile.delete_this_device_profile(authorization).err()
    });

    assert_eq!(store.calls(), Vec::<StoreCall>::new());
    assert!(
        matches!(kept, Some(OwnExitError::KeyStoreItemKept)),
        "{kept:?}"
    );
}
