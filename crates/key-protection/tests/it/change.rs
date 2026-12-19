// SPDX-License-Identifier: AGPL-3.0-only
//! Changing the password of a key file: the re-wrap by the kind of the file,
//! the refusals before any derivation, and the old password staying valid on
//! every failure before the new key file is in place.

use std::io;

use pigeon_crypto::{error::LocalProtectionError, password::Password};
use pigeon_key_protection::test_support::shared_lock::SharedLock;
use pigeon_key_protection::{
    change::{PasswordChange, change_password},
    error::KeyProtectionError,
    held_lock::{FileLock, HeldLock},
    open::OpenIntent,
    test_support::{
        Script, TestPorts,
        file_system::{FileOverrides, Forwarding},
    },
};
use pigeon_platform::key_files::{KeyFileTarget, SiblingFile, TargetRole};
use pigeon_store::{
    error::{KeyFileError, StoreError},
    key_files::{FileSystem, KeyFiles, PlatformFiles},
};

use crate::support::{
    self, KEY_FILE, LOCKED, PASSWORD, T1_LOCATOR, Tier, created_name, is_remove, key_files,
    open_at, sibling,
};
use pigeon_key_protection_charter::KeyProtectionCharter;

const NEW_PASSWORD: &str = "a different good password";

fn change(
    profile: &mut support::Profile,
    current: &str,
    new: &str,
) -> Result<(), KeyProtectionError> {
    change_password(
        &profile.files(),
        &mut profile.lock,
        &PasswordChange { current, new },
        profile.opened.protection,
        &profile.ports.ports(),
    )
}

fn opens_with(profile: &mut support::Profile, password: &str) -> bool {
    open_at(
        &profile.path,
        &mut profile.lock,
        &profile.ports,
        OpenIntent::OpenExisting,
        password,
    )
    .is_ok()
}

#[test]
fn a_changed_password_opens_the_profile_and_the_old_password_is_refused() {
    for tier in Tier::ALL {
        let mut profile = support::create(tier);

        change(&mut profile, PASSWORD, NEW_PASSWORD).unwrap();

        assert!(opens_with(&mut profile, NEW_PASSWORD), "{tier:?}");
        assert!(!opens_with(&mut profile, PASSWORD), "{tier:?}");
    }
}

#[test]
fn a_t1_change_keeps_the_item_and_the_locator_and_asks_the_store_for_the_factor() {
    let mut profile = support::create(Tier::OsKeychain);
    let name = created_name(&profile.store);
    let locator = std::fs::read(sibling(&profile.path, T1_LOCATOR)).unwrap();
    let items = profile.store.item_names();
    let read_backs = profile.store.count(support::is_read_back);

    change(&mut profile, PASSWORD, NEW_PASSWORD).unwrap();

    assert_eq!(
        std::fs::read(sibling(&profile.path, T1_LOCATOR)).unwrap(),
        locator
    );
    assert_eq!(profile.store.item_names(), items);
    assert_eq!(items, vec![name]);
    assert_eq!(profile.store.count(is_remove), 0);
    assert!(profile.store.count(support::is_read_back) > read_backs);
    assert!(opens_with(&mut profile, NEW_PASSWORD));
}

#[test]
fn a_refused_change_changes_nothing() {
    for tier in Tier::ALL {
        let mut profile = support::create(tier);
        let before = std::fs::read(sibling(&profile.path, KEY_FILE)).unwrap();
        let asked = profile.store.calls().len();

        let weak = change(&mut profile, PASSWORD, "");
        let empty = change(&mut profile, "", NEW_PASSWORD);
        let wrong = change(&mut profile, "not the password", NEW_PASSWORD);

        assert!(
            matches!(weak, Err(KeyProtectionError::Password(_))),
            "{tier:?}"
        );
        assert!(
            matches!(empty, Err(KeyProtectionError::Password(_))),
            "{tier:?}"
        );
        assert!(
            matches!(
                wrong,
                Err(KeyProtectionError::Protection(
                    LocalProtectionError::WrongPasswordOrFactor
                ))
            ),
            "{tier:?}: {:?}",
            wrong.err()
        );
        assert_eq!(
            std::fs::read(sibling(&profile.path, KEY_FILE)).unwrap(),
            before
        );
        if tier == Tier::PasswordOnly {
            assert_eq!(profile.store.calls().len(), asked, "T2 asks no store");
        }
        assert!(opens_with(&mut profile, PASSWORD), "{tier:?}");
    }
}

#[test]
fn a_wrong_factor_and_a_store_that_cannot_answer_change_nothing() {
    let mut profile = support::create(Tier::OsKeychain);
    let name = created_name(&profile.store);
    let before = std::fs::read(sibling(&profile.path, KEY_FILE)).unwrap();

    profile.store.overwrite_item(&name, [0x5a; 32]);
    let wrong_factor = change(&mut profile, PASSWORD, NEW_PASSWORD);
    let mut locked = Script::present();
    locked.read_back = Some(LOCKED);
    profile.store.set_script(locked);
    let temporary = change(&mut profile, PASSWORD, NEW_PASSWORD);

    assert!(matches!(
        wrong_factor,
        Err(KeyProtectionError::Protection(
            LocalProtectionError::WrongPasswordOrFactor
        ))
    ));
    assert!(matches!(temporary, Err(KeyProtectionError::Protection(_))));
    assert_eq!(
        std::fs::read(sibling(&profile.path, KEY_FILE)).unwrap(),
        before
    );
    assert_eq!(profile.store.count(is_remove), 0);
}

#[test]
fn a_key_file_that_claims_another_protection_than_the_open_one_is_refused_before_any_derivation() {
    let mut t1 = support::create(Tier::OsKeychain);
    let t2 = support::create(Tier::PasswordOnly);
    let asked = t1.store.calls().len();

    let refused = change_password(
        &t1.files(),
        &mut t1.lock,
        &PasswordChange {
            current: PASSWORD,
            new: NEW_PASSWORD,
        },
        t2.opened.protection,
        &t1.ports.ports(),
    );

    assert!(matches!(
        refused,
        Err(KeyProtectionError::Store(StoreError::KeyFile(
            KeyFileError::KindMismatch
        )))
    ));
    assert_eq!(
        t1.store.calls().len(),
        asked,
        "no derivation asked the store"
    );
    assert!(Password::for_unlock(PASSWORD).is_ok());
}

#[test]
fn a_handle_without_the_lock_changes_nothing() {
    let mut profile = support::create(Tier::PasswordOnly);
    let before = std::fs::read(sibling(&profile.path, KEY_FILE)).unwrap();
    let mut shared = SharedLock;

    let refused = change_password(
        &profile.files(),
        &mut shared,
        &PasswordChange {
            current: PASSWORD,
            new: NEW_PASSWORD,
        },
        profile.opened.protection,
        &profile.ports.ports(),
    );

    assert!(matches!(refused, Err(KeyProtectionError::AlreadyOpen)));
    assert_eq!(
        std::fs::read(sibling(&profile.path, KEY_FILE)).unwrap(),
        before
    );
    assert!(opens_with(&mut profile, PASSWORD));
}

/// The real file system whose write of the key file fails.
struct KeyFileWriteFails;

impl FileOverrides for KeyFileWriteFails {
    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        if target.role() == TargetRole::Sibling(SiblingFile::KeyFile) {
            return Err(io::Error::other("disk full"));
        }
        PlatformFiles.write_atomically(target, bytes)
    }
}

#[test]
fn a_failed_key_file_write_keeps_the_old_password_valid() {
    let mut profile = support::create(Tier::PasswordOnly);
    let before = std::fs::read(sibling(&profile.path, KEY_FILE)).unwrap();
    let files = Forwarding(KeyFileWriteFails);
    let failing = KeyFiles::with_kdf_cost(
        &profile.path,
        &files as &dyn FileSystem,
        profile.ports.ports().kdf_cost,
    )
    .unwrap();

    let failed = change_password(
        &failing,
        &mut profile.lock,
        &PasswordChange {
            current: PASSWORD,
            new: NEW_PASSWORD,
        },
        profile.opened.protection,
        &profile.ports.ports(),
    );

    assert!(matches!(
        failed,
        Err(KeyProtectionError::Store(StoreError::Io(_)))
    ));
    assert_eq!(
        std::fs::read(sibling(&profile.path, KEY_FILE)).unwrap(),
        before
    );
    assert!(opens_with(&mut profile, PASSWORD));
}

#[test]
fn a_key_file_of_a_hardware_kind_is_not_changed() {
    let profile = support::create(Tier::PasswordOnly);
    let path = profile.path.clone();
    let files = profile.files();
    let protection = profile.opened.protection;
    let mut lock = Box::new(profile.lock).into_profile_lock().unwrap();
    let store = pigeon_key_protection::test_support::CountingKeyStore::new(Script::present());
    let (wrap, locator) = crate::unlock::hardware_wrap_and_locator();
    let changed = files.change_kind(
        &mut lock,
        &wrap,
        Some(&locator),
        &store,
        &KeyProtectionCharter::mint(),
    );
    assert!(changed.is_ok());
    let mut held = HeldLock::held(lock);

    let refused = change_password(
        &key_files(&path, &profile.ports),
        &mut held,
        &PasswordChange {
            current: PASSWORD,
            new: NEW_PASSWORD,
        },
        protection,
        &TestPorts::with_store(Box::new(store.clone())).ports(),
    );

    assert!(refused.is_err());
    assert_eq!(store.calls().len(), 0);
}
