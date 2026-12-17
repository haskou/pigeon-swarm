// SPDX-License-Identifier: AGPL-3.0-only
//! The plan of a first run: the level it offers, and the checks before anything
//! is created.

use pigeon_crypto::{
    error::LocalProtectionError, kdf::KdfError, local_protection::protection::ProtectionLevel,
    mothers::doubles::FixedMemory,
};
use pigeon_key_protection::{
    error::KeyProtectionError,
    plan::{check_first_run, offered_level},
    test_support::{CountingKeyStore, Script, StoreCall, TestPorts, a_locked_store},
    tier::FirstRunChoice,
};
use pigeon_platform::{keystore::Availability, memory::MemInfo};

use crate::support::{self, KEY_FILE, PASSWORD, Tier, sibling};

fn ports_over(store: &CountingKeyStore) -> TestPorts {
    TestPorts::with_store(Box::new(store.clone()))
}

#[test]
fn the_offered_level_is_the_tier_the_selection_gives_and_the_store_is_asked_once() {
    let present = Tier::OsKeychain.store();
    let absent = Tier::PasswordOnly.store();

    let t1 = offered_level(&ports_over(&present).ports()).unwrap();
    let t2 = offered_level(&ports_over(&absent).ports()).unwrap();

    assert_eq!(t1, Some(ProtectionLevel::SystemLogin));
    assert_eq!(t2, Some(ProtectionLevel::PasswordOnly));
    assert_eq!(present.calls(), vec![StoreCall::Available]);
    assert_eq!(absent.calls(), vec![StoreCall::Available]);
}

#[test]
fn a_store_that_cannot_answer_offers_nothing_and_writes_nothing() {
    let locked = a_locked_store();

    let offered = offered_level(&ports_over(&locked).ports()).unwrap();

    assert_eq!(offered, None);
    assert_eq!(locked.calls(), vec![StoreCall::Available]);
}

#[test]
fn the_first_run_check_follows_the_choice_of_the_first_run() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let locked = a_locked_store();
    let ports = ports_over(&locked);

    let followed = check_first_run(
        &path,
        PASSWORD.as_bytes(),
        &ports.ports(),
        FirstRunChoice::FollowSelection,
    );
    let chosen = check_first_run(
        &path,
        PASSWORD.as_bytes(),
        &ports.ports(),
        FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
    );
    let healthy = check_first_run(
        &path,
        PASSWORD.as_bytes(),
        &ports_over(&Tier::OsKeychain.store()).ports(),
        FirstRunChoice::FollowSelection,
    );

    assert!(matches!(followed, Err(KeyProtectionError::Protection(_))));
    assert!(chosen.is_ok());
    assert!(healthy.is_ok());
}

#[test]
fn the_first_run_check_refuses_an_unusable_password_and_a_database_file_before_the_store_is_asked()
{
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let store = CountingKeyStore::new(Script::answering(Availability::Present));
    let ports = ports_over(&store);

    let empty = check_first_run(&path, b"", &ports.ports(), FirstRunChoice::FollowSelection);
    std::fs::write(&path, b"a database file").unwrap();
    let present = check_first_run(
        &path,
        PASSWORD.as_bytes(),
        &ports.ports(),
        FirstRunChoice::FollowSelection,
    );

    assert!(matches!(empty, Err(KeyProtectionError::Password(_))));
    assert!(matches!(present, Err(KeyProtectionError::AlreadyExists)));
    assert_eq!(store.calls(), Vec::<StoreCall>::new());
}

#[test]
fn a_key_file_without_its_database_is_still_a_profile_that_exists() {
    let profile = support::create(Tier::PasswordOnly);
    let ports = ports_over(&Tier::PasswordOnly.store());
    drop(profile.opened);
    std::fs::remove_file(&profile.path).unwrap();
    assert!(sibling(&profile.path, KEY_FILE).exists());

    let checked = check_first_run(
        &profile.path,
        PASSWORD.as_bytes(),
        &ports.ports(),
        FirstRunChoice::FollowSelection,
    );

    assert!(
        matches!(checked, Err(KeyProtectionError::AlreadyExists)),
        "{:?}",
        checked.err()
    );
}

#[test]
fn a_key_file_beside_its_staging_database_is_a_leftover_and_the_check_goes_on() {
    let profile = support::create(Tier::PasswordOnly);
    let ports = ports_over(&Tier::PasswordOnly.store());
    drop(profile.opened);
    std::fs::remove_file(&profile.path).unwrap();
    std::fs::write(sibling(&profile.path, ".creating"), b"the staging database").unwrap();

    let checked = check_first_run(
        &profile.path,
        PASSWORD.as_bytes(),
        &ports.ports(),
        FirstRunChoice::FollowSelection,
    );

    assert!(checked.is_ok(), "{:?}", checked.err());
}

/// Less free memory than a creation needs at the test cost: the 16 MiB test
/// matrix plus 256 MiB of headroom, one byte short.
const ONE_BYTE_SHORT: FixedMemory = FixedMemory(MemInfo {
    available: ((16 + 256) << 20) - 1,
    total: 8 << 30,
});

/// Exactly what a creation needs at the test cost.
const JUST_ENOUGH: FixedMemory = FixedMemory(MemInfo {
    available: (16 + 256) << 20,
    total: 8 << 30,
});

/// The first-run check reads the free memory after the password and before the
/// store: short, it refuses with both sizes and the store is not asked; enough,
/// it goes on to the selection. A refused password is still refused first.
#[test]
fn the_first_run_check_refuses_for_memory_after_the_password_and_before_the_store() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let check = |password: &str, memory: FixedMemory| {
        let store = Tier::OsKeychain.store();
        let ports = ports_over(&store).with_memory(Box::new(memory));
        let result = check_first_run(
            &path,
            password.as_bytes(),
            &ports.ports(),
            FirstRunChoice::FollowSelection,
        );
        (result, store.calls())
    };

    let (short, short_calls) = check(PASSWORD, ONE_BYTE_SHORT);
    let (enough, enough_calls) = check(PASSWORD, JUST_ENOUGH);
    let (bad_password, _) = check("short", ONE_BYTE_SHORT);

    assert!(matches!(
        short,
        Err(KeyProtectionError::Protection(LocalProtectionError::Kdf(
            KdfError::NotEnoughMemory {
                needed: 285_212_672,
                available: 285_212_671,
            }
        )))
    ));
    assert_eq!(short_calls, Vec::<StoreCall>::new(), "the store was asked");
    assert!(enough.is_ok());
    assert_eq!(enough_calls, vec![StoreCall::Available]);
    assert!(matches!(bad_password, Err(KeyProtectionError::Password(_))));
}
