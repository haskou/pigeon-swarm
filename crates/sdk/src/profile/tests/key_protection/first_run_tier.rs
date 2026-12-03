// SPDX-License-Identifier: AGPL-3.0-only
//! The tier a first run chooses, and the refusals that keep it from falling to T2.

use super::*;
use crate::error::StoreCause;
use crate::profile::environment::ProfileEnvironment;

#[test]
fn a_new_profile_on_an_answering_store_is_t1() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());

    let profile = create_on(&store, &path).unwrap();

    assert_eq!(profile.key_protection().unwrap(), KeyProtection::OsKeychain);
    assert_eq!(kind_on_disk(&path), T1_KIND);
    let name = created_name(&store);
    assert_eq!(name.len(), NAME_LEN);
    assert!(name.starts_with(NAME_PREFIX));
    assert_eq!(
        t1_name_on_disk(&path),
        name,
        "the locator is the prepared name"
    );
    assert_eq!(store.item_names(), vec![name]);
    assert_eq!(
        listed(&path),
        None,
        "the entry is retired once the key file is written"
    );
    assert_eq!(store.count(is_remove), 0);
    let calls = store.calls();
    let prepare = calls.iter().position(is_prepare).unwrap();
    let create = calls.iter().position(is_create).unwrap();
    assert!(
        prepare < create,
        "the name is prepared, recorded, then stored"
    );
}

#[test]
fn a_new_profile_without_a_store_is_t2_with_no_locator() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::answering(Availability::Absent));

    let profile = create_on(&store, &path).unwrap();

    assert_eq!(
        profile.key_protection().unwrap(),
        KeyProtection::PasswordOnly
    );
    assert_eq!(kind_on_disk(&path), T2_KIND);
    assert!(!sibling(&path, T1_LOCATOR).exists());
    assert_eq!(store.calls(), vec![StoreCall::Available]);
}

#[test]
fn a_temporary_store_writes_nothing_and_asks_nothing_more() {
    for reason in [
        TemporaryReason::StoreLocked,
        TemporaryReason::ServiceUnavailable,
        TemporaryReason::Unclassified,
    ] {
        let directory = tempfile::tempdir().unwrap();
        let path = database_path(&directory);
        let store = CountingKeyStore::new(Script::answering(Availability::Temporary(reason)));

        let refused = create_on(&store, &path).err().unwrap();

        assert_eq!(refused.key_store_class(), Some(KeyStoreClass::Temporary));
        assert_eq!(store.calls(), vec![StoreCall::Available], "{reason:?}");
        assert_eq!(
            file_names(directory.path()),
            Vec::<String>::new(),
            "{reason:?}"
        );
    }
}

#[test]
fn a_refused_password_or_database_file_asks_the_store_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());

    let empty = with_key_store(&store, || Profile::open_or_create(&path, b"", SEED));
    let empty_check = with_key_store(&store, || {
        Profile::check_new_in(&path, b"", &ProfileEnvironment::for_open())
    });
    test_files::write(&path, b"a database without its key file").unwrap();
    let database_file = create_on(&store, &path);

    assert!(matches!(empty, Err(ProfileError::Password(_))));
    assert!(empty_check.is_err());
    assert!(matches!(
        database_file,
        Err(ProfileError::Store(StoreCause(
            StoreError::StorageMissingOrPresent
        )))
    ));
    assert_eq!(store.calls(), Vec::<StoreCall>::new());
}

#[test]
fn check_new_refuses_on_a_temporary_store_before_a_seed_is_shown() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::answering(Availability::Temporary(
        TemporaryReason::StoreLocked,
    )));

    let refused = with_key_store(&store, || {
        Profile::check_new_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open())
    });
    let chosen = with_key_store(&store, || {
        Profile::check_new_in(
            &path,
            PASSWORD.as_bytes(),
            &ProfileEnvironment::for_open()
                .with_first_run_choice(FirstRunChoice::PasswordOnlyIfStoreCannotAnswer),
        )
    });
    store.set_script(Script::answering(Availability::Absent));
    let absent = with_key_store(&store, || {
        Profile::check_new_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open())
    });

    assert_eq!(
        refused.err().unwrap().key_store_class(),
        Some(KeyStoreClass::Temporary)
    );
    assert!(chosen.is_ok());
    assert!(absent.is_ok());
    assert_eq!(
        store.calls(),
        vec![StoreCall::Available; 3],
        "available only"
    );
    assert_eq!(file_names(directory.path()), Vec::<String>::new());
}

#[test]
fn an_existing_profile_never_asks_the_selection() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let absent = CountingKeyStore::new(Script::answering(Availability::Absent));
    drop(create_on(&absent, &path).unwrap());
    let present = CountingKeyStore::new(Script::present());

    let reopened = create_on(&present, &path).unwrap();

    assert_eq!(
        reopened.key_protection().unwrap(),
        KeyProtection::PasswordOnly
    );
    assert_eq!(present.count(is_available), 0);
}

#[test]
fn a_recovered_profile_is_t1() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let seed = crate::test_seed::from_provisioning(SEED).unwrap();
    let device_id = DeviceId::new(2).unwrap();

    let recovered = with_key_store(&store, || {
        Profile::create_with_seed_as_device(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            device_id,
            &crate::profile::environment::ProfileEnvironment::for_open(),
        )
    })
    .unwrap();

    assert_eq!(
        recovered.key_protection().unwrap(),
        KeyProtection::OsKeychain
    );
    assert_eq!(t1_name_on_disk(&path), created_name(&store));
}

/// K5: what the explicit password-only choice does, row by row.
#[test]
fn the_explicit_password_only_choice_acts_only_on_a_refusal_before_a_write() {
    let mut prepare_temporary = Script::present();
    prepare_temporary.prepare = Some(LOCKED);
    let mut create_temporary = Script::present();
    create_temporary.create = Some(LOCKED);
    let rows: [(&str, Script, Option<KeyProtection>); 4] = [
        (
            "prepare Temporary",
            prepare_temporary,
            Some(KeyProtection::PasswordOnly),
        ),
        (
            "create Temporary",
            create_temporary,
            Some(KeyProtection::PasswordOnly),
        ),
        (
            "a healthy store",
            Script::present(),
            Some(KeyProtection::OsKeychain),
        ),
        (
            "no store",
            Script::answering(Availability::Absent),
            Some(KeyProtection::PasswordOnly),
        ),
    ];
    for (row, script, choosing) in rows {
        let chosen = {
            let directory = tempfile::tempdir().unwrap();
            let path = database_path(&directory);
            let store = CountingKeyStore::new(script.clone());
            let profile = create_choosing_on(
                &store,
                &path,
                FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
            );
            profile
                .ok()
                .map(|profile| profile.key_protection().unwrap())
        };
        assert_eq!(chosen, choosing, "{row}: with the choice");
    }
}

#[test]
fn without_the_choice_a_refusal_before_a_write_is_temporary_and_writes_only_the_entry() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let mut script = Script::present();
    script.create = Some(LOCKED);
    let store = CountingKeyStore::new(script);

    let refused = create_on(&store, &path).err().unwrap();

    assert_eq!(refused.key_store_class(), Some(KeyStoreClass::Temporary));
    assert_eq!(listed(&path).map(|names| names.len()), Some(1));
    assert!(!sibling(&path, KEY_FILE).exists());
    assert!(!path.exists());
}

#[test]
fn a_record_refused_on_a_damaged_list_is_temporary_and_the_choice_gives_t2() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    test_files::write(sibling(&path, ATTEMPT_LIST), b"not a list").unwrap();
    let store = CountingKeyStore::new(Script::present());

    let refused = create_on(&store, &path).err().unwrap();
    let chosen = create_choosing_on(
        &store,
        &path,
        FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
    );

    assert!(matches!(
        refused,
        ProfileError::KeyStoreSetUp(SetUpRefusal::AttemptListMalformed)
    ));
    assert_eq!(refused.key_store_class(), Some(KeyStoreClass::Temporary));
    assert_eq!(
        chosen.unwrap().key_protection().unwrap(),
        KeyProtection::PasswordOnly
    );
    assert_eq!(store.count(is_create), 0);
}

#[test]
fn an_unusable_stale_t1_locator_refuses_the_record_and_the_choice_gives_t2() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    test_files::write(sibling(&path, T1_LOCATOR), b"left by a crash").unwrap();
    let store = CountingKeyStore::new(Script::present());

    let refused = create_on(&store, &path).err().unwrap();
    let chosen = create_choosing_on(
        &store,
        &path,
        FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
    );

    assert!(matches!(
        refused,
        ProfileError::KeyStoreSetUp(SetUpRefusal::StaleT1Locator)
    ));
    assert_eq!(refused.key_store_class(), Some(KeyStoreClass::Temporary));
    assert_eq!(
        chosen.unwrap().key_protection().unwrap(),
        KeyProtection::PasswordOnly
    );
    assert_eq!(store.count(is_create), 0, "no item is made over it");
}

/// ADR 0008 section 2.10: only a refusal the store names before it writes is
/// lowered by the choice; a list that cannot be written is an error, and no T2
/// key file is made over it.
#[test]
fn a_record_that_fails_on_the_disk_gives_no_t2_under_the_choice() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let seed = crate::test_seed::from_provisioning(SEED).unwrap();

    let failed = with_key_store(&store, || {
        Profile::open_in(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            &Forwarding(OneWriteFails::new(Failure::RecordIo)),
            &Environment::for_open()
                .with_first_run_choice(FirstRunChoice::PasswordOnlyIfStoreCannotAnswer),
        )
    });

    assert!(matches!(
        failed,
        Err(ProfileError::Store(StoreCause(StoreError::Io(
            io::ErrorKind::StorageFull
        ))))
    ));
    assert!(!sibling(&path, KEY_FILE).exists(), "no T2 key file");
    assert_eq!(store.count(is_create), 0);
}

#[test]
fn a_t1_key_file_write_refused_before_it_writes_lets_the_choice_give_t2() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let files = Forwarding(OneWriteFails::new(Failure::ListLostAfterTheRecord));
    let seed = crate::test_seed::from_provisioning(SEED).unwrap();

    let refused = create_over(&store, &path, &files).err().unwrap();
    let chosen = with_key_store(&store, || {
        Profile::open_in(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            &Forwarding(OneWriteFails::new(Failure::ListLostAfterTheRecord)),
            &Environment::for_open()
                .with_first_run_choice(FirstRunChoice::PasswordOnlyIfStoreCannotAnswer),
        )
    });

    assert!(matches!(
        refused,
        ProfileError::KeyStoreSetUp(SetUpRefusal::AttemptNotListed)
    ));
    assert_eq!(
        chosen.unwrap().key_protection().unwrap(),
        KeyProtection::PasswordOnly
    );
}

#[test]
fn once_the_t1_key_file_write_began_the_choice_gives_no_fallback() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let seed = crate::test_seed::from_provisioning(SEED).unwrap();

    let failed = with_key_store(&store, || {
        Profile::open_in(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            &Forwarding(OneWriteFails::new(Failure::KeyFile)),
            &Environment::for_open()
                .with_first_run_choice(FirstRunChoice::PasswordOnlyIfStoreCannotAnswer),
        )
    });

    assert!(matches!(
        failed,
        Err(ProfileError::Store(StoreCause(StoreError::Io(_))))
    ));
    assert!(!sibling(&path, KEY_FILE).exists(), "no T2 key file");
    assert_eq!(store.count(is_remove), 0, "the sdk removes nothing");
}

/// K5, write phase (mutant m12): the key-file double of the test above fails
/// every key-file write, so a T2 fallback would fail with the same error and
/// hide itself. This one fails only the first, so a fallback would succeed.
#[test]
fn a_failed_t1_key_file_write_gives_no_t2_key_file_under_the_choice() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let seed = crate::test_seed::from_provisioning(SEED).unwrap();

    let failed = with_key_store(&store, || {
        Profile::open_in(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            &Forwarding(OneWriteFails::new(Failure::FirstKeyFile)),
            &Environment::for_open()
                .with_first_run_choice(FirstRunChoice::PasswordOnlyIfStoreCannotAnswer),
        )
    });

    assert!(matches!(
        failed,
        Err(ProfileError::Store(StoreCause(StoreError::Io(_))))
    ));
    assert!(!sibling(&path, KEY_FILE).exists(), "no T2 key file");
    assert_eq!(store.count(is_remove), 0, "the sdk removes nothing");
}

/// K5, the class of a prepare failure (mutant n6): only a store that cannot
/// answer now is a refusal the choice lowers; a store that lost its key is not.
#[test]
fn a_store_that_answers_key_loss_to_the_name_request_is_not_lowered_by_the_choice() {
    for reason in [KeyLossReason::KeyMissing, KeyLossReason::KeyRejected] {
        let directory = tempfile::tempdir().unwrap();
        let path = database_path(&directory);
        let mut script = Script::present();
        script.prepare = Some(FactorSourceError::KeyLost(reason));
        let store = CountingKeyStore::new(script);

        let refused = create_choosing_on(
            &store,
            &path,
            FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
        )
        .err()
        .unwrap();

        assert_eq!(
            refused.key_store_class(),
            Some(KeyStoreClass::KeyLost),
            "{reason:?}"
        );
        assert!(!sibling(&path, KEY_FILE).exists(), "{reason:?}: no T2");
        assert_eq!(store.count(is_create), 0, "{reason:?}");
    }
}
