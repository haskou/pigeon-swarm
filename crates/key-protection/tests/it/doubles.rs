// SPDX-License-Identifier: AGPL-3.0-only
//! The doubles of the `test-support` feature, which the tests of this crate and
//! of its dependent stand on: a double that answers wrongly would make a product
//! test pass or fail for no reason of the product.

use std::os::unix::fs::PermissionsExt;

use pigeon_key_protection::{
    clean_up::clean_up_under_lock,
    held_lock::FileLock,
    test_support::{
        CountingKeyStore, Crash, NAME_LEN, NAME_PREFIX, Script, TestPorts, UnitKeyStore,
        file_system::{FileOverrides, Forwarding},
    },
};
use pigeon_platform::{
    keystore::{
        FactorSource, FactorSourceError, HardwareInput, KeyLocator, RawOutput, T1Value,
        TemporaryReason,
    },
    profile_lock::ProfileLock,
};
use pigeon_store::key_files::{KeyFiles, PlatformFiles};

use crate::support::{
    self, KEY_FILE, PASSWORD, T1_LOCATOR, Tier, create_over, created_name, key_files, listed,
    sibling,
};

/// A file system that changes nothing: every call is the real one.
struct Plain;

impl FileOverrides for Plain {}

#[test]
fn the_names_of_the_store_double_follow_the_160_byte_layout() {
    for n in [1, 2, 255] {
        let name = CountingKeyStore::name(n);

        assert_eq!(name.len(), NAME_LEN, "{n}");
        assert!(name.starts_with(NAME_PREFIX), "{n}");
        let digits = std::str::from_utf8(&name[NAME_PREFIX.len()..]).unwrap();
        assert_eq!(u64::from_str_radix(digits, 16).unwrap(), n, "{n}");
    }
}

#[test]
fn the_store_double_makes_a_new_name_for_each_profile_and_keeps_a_planted_item() {
    let store = Tier::OsKeychain.store();
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();

    drop(create_over(&first.path().join("one.db"), &store, &PlatformFiles).unwrap());
    drop(create_over(&second.path().join("two.db"), &store, &PlatformFiles).unwrap());

    let made: Vec<Vec<u8>> = store
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            pigeon_key_protection::test_support::StoreCall::Create(name) => Some(name),
            _ => None,
        })
        .collect();
    assert_eq!(
        made,
        vec![CountingKeyStore::name(1), CountingKeyStore::name(2)]
    );
    let planted = CountingKeyStore::name(9);
    store.plant_item(&planted, [7; T1Value::LEN]);
    assert!(store.item_names().contains(&planted));
    let mut out = RawOutput::with_length(T1Value::LEN).unwrap();
    let written = store
        .raw_output(&KeyLocator::new(planted), HardwareInput::Stored, &mut out)
        .unwrap();
    assert_eq!(written, T1Value::LEN);
    assert_eq!(out.bytes(), &[7; T1Value::LEN]);
}

#[test]
fn the_unit_store_refuses_every_read_as_temporary() {
    let mut out = RawOutput::with_length(T1Value::LEN).unwrap();

    let refused = UnitKeyStore.raw_output(
        &KeyLocator::new(CountingKeyStore::name(1)),
        HardwareInput::Stored,
        &mut out,
    );

    assert_eq!(
        refused,
        Err(FactorSourceError::Temporary(
            TemporaryReason::ServiceUnavailable
        ))
    );
}

#[test]
fn a_forwarding_file_system_without_overrides_is_the_real_one_for_modes_and_creation() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let store = Tier::OsKeychain.store();
    let files = Forwarding(Plain);
    let ports = TestPorts::with_store(Box::new(store.clone()));

    drop(create_over(&path, &store, &files).unwrap());

    let key_file = sibling(&path, KEY_FILE);
    let locator = sibling(&path, T1_LOCATOR);
    assert!(key_file.exists() && locator.exists());
    let forwarded = KeyFiles::with_kdf_cost(&path, &files, ports.ports().kdf_cost).unwrap();
    let kind = forwarded.read_for_unlock().unwrap().0.factor_kind();
    let owner_only = |files: &KeyFiles<'_>| -> Vec<bool> {
        files
            .owner_only_modes(kind)
            .into_iter()
            .map(|(_, mode)| mode.unwrap())
            .collect()
    };
    assert_eq!(owner_only(&forwarded), vec![true, true]);
    for file in [&key_file, &locator] {
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    assert_eq!(owner_only(&forwarded), vec![false, false]);

    forwarded.restrict_to_owner(kind).unwrap();

    assert_eq!(owner_only(&forwarded), vec![true, true]);
    assert_eq!(
        std::fs::metadata(&key_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn a_forwarding_file_system_without_overrides_retires_the_attempts_it_cleaned_up() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let mut script = Script::present();
    script.crash = Some(Crash::BeforeTheReply);
    let store = CountingKeyStore::new(script);
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        create_over(&path, &store, &PlatformFiles)
    }));
    assert!(crashed.is_err(), "the scripted crash did not happen");
    let name = created_name(&store);
    assert_eq!(listed(&path), Some(vec![name.clone()]));
    store.set_script(Script::present());
    let ports = TestPorts::with_store(Box::new(store.clone()));
    let files = Forwarding(Plain);
    let mut lock = ProfileLock::acquire(&path).unwrap();

    clean_up_under_lock(
        &KeyFiles::with_kdf_cost(&path, &files, ports.ports().kdf_cost).unwrap(),
        &mut lock,
        &ports.ports(),
    );

    assert_eq!(listed(&path), None, "the entry was retired");
    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
}

#[test]
fn a_forwarding_file_system_without_overrides_lists_and_removes_a_stray_locator() {
    let listed_profile = support::create(Tier::OsKeychain);
    let locator_bytes = std::fs::read(sibling(&listed_profile.path, T1_LOCATOR)).unwrap();
    let t2 = support::create(Tier::PasswordOnly);
    let stray = sibling(&t2.path, T1_LOCATOR);
    std::fs::write(&stray, &locator_bytes).unwrap();
    drop(t2.opened);
    let mut held = t2.lock;
    let reopened = support::open_at(
        &t2.path,
        &mut held,
        &t2.ports,
        pigeon_key_protection::open::OpenIntent::OpenExisting,
        PASSWORD,
    )
    .unwrap();
    let token = reopened.token.unwrap();
    let files = Forwarding(Plain);
    let forwarded = KeyFiles::with_kdf_cost(&t2.path, &files, t2.ports.ports().kdf_cost).unwrap();
    drop(reopened);
    let mut lock = Box::new(held).into_profile_lock().unwrap();

    forwarded.remove_other_locators(&mut lock, token).unwrap();

    assert!(!stray.exists(), "the stray locator was removed");
    let name = KeyLocator::new(
        key_files(&listed_profile.path, &listed_profile.ports)
            .read_for_unlock()
            .unwrap()
            .1
            .unwrap()
            .payload()
            .to_vec(),
    );
    assert_eq!(listed(&t2.path), Some(vec![name.bytes().to_vec()]));
}
