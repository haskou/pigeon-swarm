// SPDX-License-Identifier: AGPL-3.0-only
//! The keys of the draft of a new device: a password-only wrap that opens with
//! the password, a database key that opens under the draft key, and a device key.

use pigeon_crypto::{
    kdf::RamPolicy,
    local_protection::{
        PasswordRule, UnlockEnvironment, database_key::open_database_key,
        protection::ProtectionLevel, unlock_password_only,
    },
    password::Password,
};
use pigeon_key_protection::{
    draft::new_draft,
    error::KeyProtectionError,
    ports::Ports,
    set_up::{DraftKeys, begin_linked_t1},
    staged::KeyFileTier,
    test_support::{CountingKeyStore, Script, TestPorts},
};
use pigeon_store::database::Database;

use crate::support::{self, PASSWORD, Tier, seed};
use pigeon_key_protection_charter::KeyProtectionCharter;

fn environment<'a>(ports: &'a Ports<'a>) -> UnlockEnvironment<'a> {
    UnlockEnvironment {
        password_rule: PasswordRule::Mandatory,
        memory: ports.memory,
        clock: ports.clock,
        budget: ports.budget,
        upgrade_gate: ports.upgrade_gate,
        kdf_cost: ports.kdf_cost,
    }
}

#[test]
fn a_draft_wraps_its_root_key_under_the_password_only_and_the_wrap_opens_with_it() {
    let test_ports = TestPorts::default();
    let ports = test_ports.ports();

    let draft = new_draft(PASSWORD, &seed(), &ports).unwrap();

    assert_eq!(draft.protection.level(), ProtectionLevel::PasswordOnly);
    let right = Password::for_unlock(PASSWORD).unwrap();
    let wrong = Password::for_unlock("another password").unwrap();
    let environment = environment(&ports);
    assert!(
        unlock_password_only(
            &draft.wrapped_root_key,
            &right,
            RamPolicy::Checked,
            &|| {},
            &environment,
            &KeyProtectionCharter::mint()
        )
        .is_ok()
    );
    assert!(
        unlock_password_only(
            &draft.wrapped_root_key,
            &wrong,
            RamPolicy::Checked,
            &|| {},
            &environment,
            &KeyProtectionCharter::mint()
        )
        .is_err()
    );
}

#[test]
fn the_database_key_of_a_draft_opens_under_its_root_key_and_keys_a_database() {
    let test_ports = TestPorts::default();
    let ports = test_ports.ports();
    let draft = new_draft(PASSWORD, &seed(), &ports).unwrap();
    let password = Password::for_unlock(PASSWORD).unwrap();
    let (root_key, _) = unlock_password_only(
        &draft.wrapped_root_key,
        &password,
        RamPolicy::Checked,
        &|| {},
        &environment(&ports),
        &KeyProtectionCharter::mint(),
    )
    .unwrap()
    .into_parts(&KeyProtectionCharter::mint());

    let opened = open_database_key(&root_key, &draft.wrapped_database_key).unwrap();

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("draft.db");
    drop(Database::create(&path, &draft.database_key).unwrap());
    let reopened = Database::open(&path, &opened).unwrap();
    draft.key.bind_with_seed(&reopened, &seed()).unwrap();
    assert!(
        draft
            .key
            .check_open_account(&reopened, Some(&seed()))
            .is_ok()
    );
}

#[test]
fn a_draft_has_a_device_key_of_its_own_each_time_and_refuses_a_password_that_cannot_be_set() {
    let test_ports = TestPorts::default();
    let ports = test_ports.ports();

    let first = new_draft(PASSWORD, &seed(), &ports).unwrap();
    let second = new_draft(PASSWORD, &seed(), &ports).unwrap();
    let refused = new_draft("", &seed(), &ports);

    assert_ne!(
        first.device_key.public_key().unwrap(),
        second.device_key.public_key().unwrap()
    );
    assert!(matches!(refused, Err(KeyProtectionError::Password(_))));
}

#[test]
fn a_linked_device_keeps_the_draft_wraps_on_t2_and_rewraps_them_on_t1() {
    let draft_ports = TestPorts::default();
    let draft = new_draft(PASSWORD, &seed(), &draft_ports.ports()).unwrap();
    let password = Password::for_set(PASSWORD).unwrap();
    let keys = DraftKeys {
        root_key: &draft.wrapped_root_key,
        database_key: &draft.wrapped_database_key,
        password: &password,
    };

    for tier in Tier::ALL {
        let profile = support::create(tier);
        let store = tier.store();
        let ports = TestPorts::with_store(Box::new(store.clone()));
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("linked.db");
        let files = support::key_files(&path, &ports);
        let mut lock = pigeon_platform::profile_lock::ProfileLock::acquire(&path).unwrap();

        let tier_of_the_file = begin_linked_t1(&files, &mut lock, &keys, &ports.ports()).unwrap();

        match (tier, tier_of_the_file) {
            (Tier::OsKeychain, KeyFileTier::OsKeychain { .. }) => {
                assert_eq!(store.item_names().len(), 1);
                assert!(support::listed(&path).is_some(), "the attempt is recorded");
            }
            (Tier::PasswordOnly, KeyFileTier::PasswordOnly { key_file: file, .. }) => {
                assert_eq!(store.item_names().len(), 0);
                assert_eq!(file.factor_kind(), 0x20);
            }
            _ => panic!("{tier:?}: the wrong tier of the key file"),
        }
        drop(profile);
    }
}

#[test]
fn a_linked_device_falls_back_to_the_draft_wraps_only_under_the_password_only_choice() {
    let draft_ports = TestPorts::default();
    let draft = new_draft(PASSWORD, &seed(), &draft_ports.ports()).unwrap();
    let password = Password::for_set(PASSWORD).unwrap();
    let keys = DraftKeys {
        root_key: &draft.wrapped_root_key,
        database_key: &draft.wrapped_database_key,
        password: &password,
    };
    for damaged_list in [true, false] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("linked.db");
        let store = if damaged_list {
            std::fs::write(
                support::sibling(&path, support::ATTEMPT_LIST),
                b"not a list",
            )
            .unwrap();
            Tier::OsKeychain.store()
        } else {
            let mut script = Script::present();
            script.prepare = Some(support::LOCKED);
            CountingKeyStore::new(script)
        };
        let following = TestPorts::with_store(Box::new(store.clone()));
        let choosing = TestPorts::with_store(Box::new(store.clone())).with_first_run_choice(
            pigeon_key_protection::tier::FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
        );
        let mut lock = pigeon_platform::profile_lock::ProfileLock::acquire(&path).unwrap();

        let followed = begin_linked_t1(
            &support::key_files(&path, &following),
            &mut lock,
            &keys,
            &following.ports(),
        );
        assert!(followed.is_err(), "damaged list: {damaged_list}");
        let chosen = begin_linked_t1(
            &support::key_files(&path, &choosing),
            &mut lock,
            &keys,
            &choosing.ports(),
        );

        assert!(
            matches!(chosen, Ok(KeyFileTier::PasswordOnly { .. })),
            "damaged list: {damaged_list}"
        );
        assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
    }
}
