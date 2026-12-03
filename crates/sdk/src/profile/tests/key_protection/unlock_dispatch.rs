// SPDX-License-Identifier: AGPL-3.0-only
//! The dispatch of an unlock by the kind of the key file.

use super::*;
use crate::error::ProtectionCause;
use crate::profile::environment::ProfileEnvironment;

#[test]
fn a_t1_profile_reopens_with_password_and_factor() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let first_key = public_key_of(&create_on(&store, &path).unwrap());
    let name = created_name(&store);

    let reopened = open_on(&store, &path).unwrap();

    assert_eq!(public_key_of(&reopened), first_key);
    assert!(store.calls().contains(&StoreCall::RawOutput(name)));
    assert_eq!(
        store.count(is_available),
        1,
        "only the first run asks available"
    );
}

#[test]
fn a_wrong_password_and_a_wrong_factor_are_one_error() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    drop(create_on(&store, &path).unwrap());
    let name = created_name(&store);
    let before = files_of(directory.path());

    let wrong_password = with_key_store(&store, || {
        Profile::open_existing_in(&path, b"another password", &ProfileEnvironment::for_open())
    });
    store.overwrite_item(&name, [0x5a; 32]);
    let wrong_factor = open_on(&store, &path);

    for refused in [wrong_password, wrong_factor] {
        assert!(matches!(
            refused,
            Err(ProfileError::Protection(ProtectionCause(
                LocalProtectionError::WrongPasswordOrFactor
            )))
        ));
    }
    assert_eq!(files_of(directory.path()), before);
}

#[test]
fn a_temporary_store_at_unlock_changes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    drop(create_on(&store, &path).unwrap());
    let before = files_of(directory.path());
    let mut locked = Script::present();
    locked.read_back = Some(LOCKED);
    store.set_script(locked);

    let refused = open_on(&store, &path).err().unwrap();

    assert_eq!(refused.key_store_class(), Some(KeyStoreClass::Temporary));
    assert_eq!(files_of(directory.path()), before);
    assert_eq!(store.count(is_remove), 0);
}

#[test]
fn a_missing_item_at_unlock_is_key_loss_and_deletes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    drop(create_on(&store, &path).unwrap());
    let before = files_of(directory.path());
    let mut missing = Script::present();
    missing.read_back = Some(FactorSourceError::KeyLost(KeyLossReason::KeyMissing));
    store.set_script(missing);

    let refused = open_on(&store, &path).err().unwrap();

    assert_eq!(refused.key_store_class(), Some(KeyStoreClass::KeyLost));
    assert_eq!(files_of(directory.path()), before);
    assert_eq!(store.count(is_remove), 0);
}

#[test]
fn an_unusable_locator_is_key_loss_and_asks_the_store_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    drop(create_on(&store, &path).unwrap());
    let locator = sibling(&path, T1_LOCATOR);
    let asked = store.calls().len();

    test_files::remove_file(&locator).unwrap();
    let missing = open_on(&store, &path).err().unwrap();
    test_files::write(&locator, [1, 0x20, 1, 2, 3]).unwrap();
    let wrong_kind = open_on(&store, &path).err().unwrap();

    for refused in [missing, wrong_kind] {
        assert_eq!(refused.key_store_class(), Some(KeyStoreClass::KeyLost));
    }
    assert_eq!(store.calls().len(), asked, "the store is asked nothing");
}

#[test]
fn authorize_on_a_t1_profile_asks_the_factor() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let profile = create_on(&store, &path).unwrap();
    let name = created_name(&store);
    let read_backs = || store.count(|call| matches!(call, StoreCall::RawOutput(_)));
    let before = read_backs();

    let right = with_key_store(&store, || profile.authorize(PASSWORD.as_bytes()));
    let after_right = read_backs();
    let wrong = with_key_store(&store, || profile.authorize(b"another password"));
    let mut locked = Script::present();
    locked.read_back = Some(LOCKED);
    store.set_script(locked);
    let temporary = with_key_store(&store, || profile.authorize(PASSWORD.as_bytes()));

    assert!(right.is_ok());
    assert!(after_right > before, "the factor of {name:?} was asked");
    assert!(matches!(
        wrong,
        Err(ProfileError::Protection(ProtectionCause(
            LocalProtectionError::WrongPasswordOrFactor
        )))
    ));
    assert_eq!(
        temporary.err().unwrap().key_store_class(),
        Some(KeyStoreClass::Temporary)
    );
    assert_eq!(
        store.count(is_remove),
        0,
        "a confirmation cleans nothing up"
    );
}
