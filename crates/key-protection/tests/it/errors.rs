// SPDX-License-Identifier: AGPL-3.0-only
//! One test per arm of `KeyProtectionError`: the operation that gives it, and the
//! arms that only a conversion gives.

use pigeon_core::account::seed_account_keys;
use pigeon_crypto::{
    error::{CryptoError, LocalProtectionError, PasswordError, SeedError},
    factor::FactorError,
    seed::Seed,
};
use pigeon_key_protection::{
    binding::{check_account, check_bound_to},
    class::SetUpRefusal,
    confirm::confirm_password,
    draft::new_draft,
    error::KeyProtectionError,
    held_lock::HeldLock,
    open::OpenIntent,
    plan::check_first_run,
    test_support::{TestPorts, a_locked_store},
    tier::FirstRunChoice,
};
use pigeon_platform::keystore::TemporaryReason;
use pigeon_store::{
    database::Database,
    error::{IdentityError, KeyFileError, StoreError},
};

use crate::support::{
    self, ATTEMPT_LIST, KEY_FILE, PASSWORD, Tier, another_seed, open_at, seed, sibling,
};

#[test]
fn a_password_that_is_not_utf8_is_the_encoding_error() {
    let profile = support::create(Tier::PasswordOnly);

    let confirmed = confirm_password(
        &profile.path,
        profile.database(),
        &[0xff, 0xfe],
        &profile.ports.ports(),
    );
    let first_run = check_first_run(
        &profile.directory.path().join("another.db"),
        &[0xff],
        &profile.ports.ports(),
        FirstRunChoice::FollowSelection,
    );

    assert!(matches!(
        confirmed,
        Err(KeyProtectionError::PasswordEncoding)
    ));
    assert!(matches!(
        first_run,
        Err(KeyProtectionError::PasswordEncoding)
    ));
}

#[test]
fn a_password_that_cannot_be_used_is_the_password_error() {
    let mut profile = support::create(Tier::PasswordOnly);

    let unlocking = open_at(
        &profile.path,
        &mut profile.lock,
        &profile.ports,
        OpenIntent::OpenExisting,
        "",
    );
    let drafting = new_draft("", &seed(), &profile.ports.ports());

    assert!(matches!(
        unlocking,
        Err(KeyProtectionError::Password(PasswordError::Empty))
    ));
    assert!(matches!(
        drafting,
        Err(KeyProtectionError::Password(PasswordError::Empty))
    ));
}

#[test]
fn a_wrong_password_is_the_protection_error_and_the_seed_and_crypto_arms_convert() {
    let mut profile = support::create(Tier::PasswordOnly);

    let wrong = open_at(
        &profile.path,
        &mut profile.lock,
        &profile.ports,
        OpenIntent::OpenExisting,
        "another password",
    );

    assert!(matches!(
        wrong,
        Err(KeyProtectionError::Protection(
            LocalProtectionError::WrongPasswordOrFactor
        ))
    ));
    let bad_seed = Seed::from_provisioning(b"too short").err().unwrap();
    assert!(matches!(
        KeyProtectionError::from(bad_seed),
        KeyProtectionError::Seed(SeedError::WrongLength)
    ));
    assert!(matches!(
        KeyProtectionError::from(CryptoError::Internal),
        KeyProtectionError::Crypto(CryptoError::Internal)
    ));
}

#[test]
fn a_seed_of_another_account_is_the_account_mismatch() {
    let profile = support::create(Tier::PasswordOnly);
    let other = another_seed();

    let checked = profile
        .opened
        .key
        .check_open_account(profile.database(), Some(&other));
    let bound = check_bound_to(profile.database(), &other);
    let account_of_other = seed_account_keys(&other).unwrap();
    let account = check_account(profile.database(), account_of_other.account_id());
    let rebound = profile
        .opened
        .key
        .bind_with_seed(profile.database(), &other);

    assert!(check_bound_to(profile.database(), &seed()).is_ok());
    assert!(matches!(checked, Err(KeyProtectionError::AccountMismatch)));
    assert!(matches!(
        bound,
        Err(StoreError::Identity(IdentityError::AccountMismatch))
    ));
    assert!(matches!(account, Err(KeyProtectionError::AccountMismatch)));
    assert!(rebound.is_err());
}

#[test]
fn a_profile_that_exists_is_the_already_exists_error_for_a_new_one() {
    let mut profile = support::create(Tier::PasswordOnly);

    let again = support::create_at(
        &profile.path,
        &mut profile.lock,
        &profile.ports,
        &seed(),
        PASSWORD,
    );
    let first_run = check_first_run(
        &profile.path,
        PASSWORD.as_bytes(),
        &profile.ports.ports(),
        FirstRunChoice::FollowSelection,
    );

    assert!(matches!(again, Err(KeyProtectionError::AlreadyExists)));
    assert!(matches!(first_run, Err(KeyProtectionError::AlreadyExists)));
}

#[test]
fn a_second_handle_on_the_same_file_is_the_already_open_error() {
    let profile = support::create(Tier::PasswordOnly);

    let second = HeldLock::take(&profile.path);
    let shared = HeldLock::shared_for_tests().into_profile_lock();

    assert!(matches!(second, Err(KeyProtectionError::AlreadyOpen)));
    assert!(matches!(shared, Err(KeyProtectionError::AlreadyOpen)));
}

#[test]
fn a_path_with_no_profile_is_a_store_error_for_an_open_that_never_creates() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let ports = TestPorts::default();
    let mut lock = HeldLock::take(&path).unwrap();

    let refused = open_at(&path, &mut lock, &ports, OpenIntent::OpenExisting, PASSWORD);

    assert!(matches!(
        refused,
        Err(KeyProtectionError::Store(StoreError::KeyFile(
            KeyFileError::NoProfile
        )))
    ));
}

#[test]
fn a_damaged_attempt_list_is_the_key_store_set_up_error_and_the_choice_does_not_hide_it() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    std::fs::write(sibling(&path, ATTEMPT_LIST), b"not a list").unwrap();
    let ports = TestPorts::with_store(Box::new(Tier::OsKeychain.store()));
    let mut lock = HeldLock::take(&path).unwrap();

    let refused = support::create_at(&path, &mut lock, &ports, &seed(), PASSWORD);

    assert!(
        matches!(
            refused,
            Err(KeyProtectionError::KeyStoreSetUp(
                SetUpRefusal::AttemptListMalformed
            ))
        ),
        "{:?}",
        refused.err()
    );
    assert!(!path.exists());
    assert!(!sibling(&path, KEY_FILE).exists());
}

#[test]
fn a_store_that_cannot_answer_is_a_temporary_protection_error_and_the_choice_creates_t2() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let store = a_locked_store();
    let ports = TestPorts::with_store(Box::new(store.clone()));
    let mut lock = HeldLock::take(&path).unwrap();

    let refused = support::create_at(&path, &mut lock, &ports, &seed(), PASSWORD);

    assert!(
        matches!(
            refused,
            Err(KeyProtectionError::Protection(
                LocalProtectionError::Factor(FactorError::Temporary(TemporaryReason::StoreLocked))
            ))
        ),
        "{:?}",
        refused.err()
    );
    assert!(!sibling(&path, KEY_FILE).exists());
    assert_eq!(store.count(support::is_create), 0, "no item was made");

    let choosing = TestPorts::with_store(Box::new(store))
        .with_first_run_choice(FirstRunChoice::PasswordOnlyIfStoreCannotAnswer);
    let created = support::create_at(&path, &mut lock, &choosing, &seed(), PASSWORD);
    assert!(created.is_ok(), "{:?}", created.err());
    assert!(sibling(&path, KEY_FILE).exists());
}

#[test]
fn a_database_without_its_records_is_the_record_missing_error() {
    let profile = support::create(Tier::PasswordOnly);
    let (database_key, _wrapped) = profile.opened.key.scratch_database_key_for_tests().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let bare = Database::create(&directory.path().join("bare.db"), &database_key).unwrap();

    let without_seed = profile.opened.key.check_open_account(&bare, None);
    let with_seed = profile.opened.key.check_open_account(&bare, Some(&seed()));
    let account =
        profile
            .opened
            .key
            .stored_account(&bare, support::device(1), support::registration(7));

    assert!(matches!(
        without_seed,
        Err(KeyProtectionError::RecordMissing)
    ));
    assert!(matches!(with_seed, Err(KeyProtectionError::RecordMissing)));
    assert!(matches!(account, Err(KeyProtectionError::RecordMissing)));
}

#[test]
fn the_account_of_a_profile_is_the_one_its_seed_names() {
    let profile = support::create(Tier::PasswordOnly);
    let expected = *seed_account_keys(&seed()).unwrap().account_id();

    let stored = profile
        .opened
        .key
        .check_open_account(profile.database(), None)
        .unwrap();
    let caller = profile
        .opened
        .key
        .check_open_account(profile.database(), Some(&seed()))
        .unwrap();
    let account = profile
        .opened
        .key
        .stored_account(
            profile.database(),
            support::device(1),
            support::registration(7),
        )
        .unwrap();

    assert_eq!(stored, expected);
    assert_eq!(caller, expected);
    assert_eq!(*account.keys().unwrap().account_id(), expected);
}

#[test]
fn confirm_password_unlocks_again_on_every_call_and_refuses_a_foreign_key_file() {
    let profile = support::create(Tier::PasswordOnly);
    let foreign = support::create(Tier::PasswordOnly);
    let ports = profile.ports.ports();
    let expected = *seed_account_keys(&seed()).unwrap().account_id();

    let confirmed = confirm_password(
        &profile.path,
        profile.database(),
        PASSWORD.as_bytes(),
        &ports,
    );
    let wrong = confirm_password(
        &profile.path,
        profile.database(),
        b"another password",
        &ports,
    );
    std::fs::copy(
        sibling(&foreign.path, KEY_FILE),
        sibling(&profile.path, KEY_FILE),
    )
    .unwrap();
    let copied = confirm_password(
        &profile.path,
        profile.database(),
        PASSWORD.as_bytes(),
        &ports,
    );

    assert_eq!(confirmed.unwrap().0, expected);
    assert!(matches!(wrong, Err(KeyProtectionError::Protection(_))));
    assert!(
        matches!(copied, Err(KeyProtectionError::Protection(_))),
        "{:?}",
        copied.err()
    );
}
