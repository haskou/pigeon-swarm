// SPDX-License-Identifier: AGPL-3.0-only
//! The unlock dispatched by the kind of the key file: T2 with the password, T1
//! with the password and the factor, and a kind this build does not unlock.

use pigeon_crypto::{
    error::LocalProtectionError,
    factor::FactorError,
    local_protection::{WrappedRootKey, protection::ProtectionLevel},
};
use pigeon_key_protection::{
    error::KeyProtectionError,
    held_lock::{FileLock, HeldLock},
    open::OpenIntent,
    test_support::{CountingKeyStore, Script, StoreCall, TestPorts},
};
use pigeon_platform::keystore::{FactorSourceError, KeyLossReason, TemporaryReason};
use pigeon_store::{
    error::StoreError,
    key_files::{KindChanged, Locator},
};

use crate::support::{
    self, LOCKED, PASSWORD, T1_LOCATOR, Tier, created_name, files_of, is_read_back, is_remove,
    open_at, sibling,
};
use pigeon_key_protection_charter::KeyProtectionCharter;

/// A structurally valid wrap of the hardware kind `windows-tpm` (`0x02`) and the
/// locator that kind needs: it never opens, it only names the kind.
pub fn hardware_wrap_and_locator() -> (WrappedRootKey, Locator) {
    let mut bytes = vec![1, 0x01, 0x02, 0, 1, 0x13];
    bytes.extend_from_slice(&262_144_u32.to_le_bytes());
    bytes.extend_from_slice(&3_u32.to_le_bytes());
    bytes.extend_from_slice(&4_u32.to_le_bytes());
    bytes.extend_from_slice(&[0x01; 16]);
    bytes.extend_from_slice(&[0xaa; 12 + 48]);
    (
        WrappedRootKey::from_bytes(&bytes).unwrap(),
        Locator::new(0x02, vec![0x01; 284]).unwrap(),
    )
}

fn open_over(
    store: &CountingKeyStore,
    path: &std::path::Path,
    password: &str,
) -> Result<pigeon_key_protection::open::Opened, KeyProtectionError> {
    let ports = TestPorts::with_store(Box::new(store.clone()));
    let mut lock = HeldLock::take(path).unwrap();
    open_at(path, &mut lock, &ports, OpenIntent::OpenExisting, password)
}

#[test]
fn a_t1_profile_reopens_with_the_password_and_the_factor_and_a_t2_profile_asks_no_store() {
    let t1 = support::create(Tier::OsKeychain);
    let t2 = support::create(Tier::PasswordOnly);
    let name = created_name(&t1.store);
    let first = t1.store.count(is_read_back);
    let asked = t2.store.calls().len();

    let mut t1 = t1;
    let reopened = open_at(
        &t1.path,
        &mut t1.lock,
        &t1.ports,
        OpenIntent::OpenExisting,
        PASSWORD,
    )
    .unwrap();
    let mut t2 = t2;
    open_at(
        &t2.path,
        &mut t2.lock,
        &t2.ports,
        OpenIntent::OpenExisting,
        PASSWORD,
    )
    .unwrap();

    assert_eq!(reopened.protection.level(), ProtectionLevel::SystemLogin);
    assert!(t1.store.calls().contains(&StoreCall::RawOutput(name)));
    assert!(t1.store.count(is_read_back) > first, "the factor was asked");
    assert_eq!(
        t1.store.count(support::is_available),
        1,
        "only the first run asks"
    );
    assert_eq!(
        t2.store.calls().len(),
        asked,
        "a T2 unlock asks the store nothing"
    );
}

#[test]
fn a_wrong_password_and_a_wrong_factor_are_one_error_and_change_nothing() {
    let profile = support::create(Tier::OsKeychain);
    let name = created_name(&profile.store);
    let (path, store) = (profile.path.clone(), profile.store.clone());
    let directory = profile.directory;
    drop((profile.opened, profile.lock));
    let before = files_of(directory.path());

    let wrong_password = open_over(&store, &path, "another password");
    store.overwrite_item(&name, [0x5a; 32]);
    let wrong_factor = open_over(&store, &path, PASSWORD);

    for refused in [wrong_password, wrong_factor] {
        assert!(
            matches!(
                refused,
                Err(KeyProtectionError::Protection(
                    LocalProtectionError::WrongPasswordOrFactor
                ))
            ),
            "{:?}",
            refused.err()
        );
    }
    assert_eq!(files_of(directory.path()), before);
}

#[test]
fn a_store_that_cannot_answer_or_has_lost_the_item_changes_and_removes_nothing() {
    let profile = support::create(Tier::OsKeychain);
    let (path, store) = (profile.path.clone(), profile.store.clone());
    let directory = profile.directory;
    drop((profile.opened, profile.lock));
    let before = files_of(directory.path());

    let mut locked = Script::present();
    locked.read_back = Some(LOCKED);
    store.set_script(locked);
    let temporary = open_over(&store, &path, PASSWORD);
    let mut lost = Script::present();
    lost.read_back = Some(FactorSourceError::KeyLost(KeyLossReason::KeyMissing));
    store.set_script(lost);
    let key_loss = open_over(&store, &path, PASSWORD);

    assert!(matches!(
        temporary,
        Err(KeyProtectionError::Protection(
            LocalProtectionError::Factor(FactorError::Temporary(TemporaryReason::StoreLocked))
        ))
    ));
    assert!(matches!(
        key_loss,
        Err(KeyProtectionError::Protection(
            LocalProtectionError::Factor(FactorError::KeyLost(KeyLossReason::KeyMissing))
        ))
    ));
    assert_eq!(files_of(directory.path()), before);
    assert_eq!(store.count(is_remove), 0);
}

#[test]
fn an_unusable_locator_refuses_the_unlock_and_asks_the_store_nothing() {
    let profile = support::create(Tier::OsKeychain);
    let (path, store) = (profile.path.clone(), profile.store.clone());
    drop((profile.opened, profile.lock));
    let locator = sibling(&path, T1_LOCATOR);
    let asked = store.calls().len();

    std::fs::remove_file(&locator).unwrap();
    let missing = open_over(&store, &path, PASSWORD);
    std::fs::write(&locator, [1, 0x20, 1, 2, 3]).unwrap();
    let wrong_kind = open_over(&store, &path, PASSWORD);

    for refused in [missing, wrong_kind] {
        assert!(
            matches!(
                refused,
                Err(KeyProtectionError::Store(StoreError::KeyFile(_)))
            ),
            "{:?}",
            refused.err()
        );
    }
    assert_eq!(store.calls().len(), asked, "the store is asked nothing");
}

#[test]
fn a_key_file_of_a_hardware_kind_is_wrong_adapter_and_never_read_through_the_t1_store() {
    let profile = support::create(Tier::PasswordOnly);
    let path = profile.path.clone();
    let files = profile.files();
    let directory = profile.directory;
    let mut lock = Box::new(profile.lock).into_profile_lock().unwrap();
    drop(profile.opened);
    let store = CountingKeyStore::new(Script::present());
    let (wrap, locator) = hardware_wrap_and_locator();
    let changed = files.change_kind(
        &mut lock,
        &wrap,
        Some(&locator),
        &store,
        &KeyProtectionCharter::mint(),
    );
    assert_eq!(changed.unwrap(), KindChanged::Complete);
    drop(lock);

    let refused = open_over(&store, &path, PASSWORD);

    assert!(matches!(
        refused,
        Err(KeyProtectionError::Protection(
            LocalProtectionError::Factor(FactorError::Temporary(TemporaryReason::WrongAdapter))
        ))
    ));
    assert_eq!(store.calls(), Vec::<StoreCall>::new());
    drop(directory);
}
