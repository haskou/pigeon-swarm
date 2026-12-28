// SPDX-License-Identifier: AGPL-3.0-only
//! The clean-up of the attempt list at an open and at a creation.

use super::super::helpers::files_of;
use super::*;
use crate::error::ProtectionCause;
use crate::profile::UnlockRefusal;
use crate::profile::environment::ProfileEnvironment;
use pigeon_key_protection::t1_store::T1Store;

#[test]
fn a_stray_listed_at_this_open_is_removed_at_this_open() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    drop(t2_profile(&path));
    let stray = CountingKeyStore::name(7);
    let mut locator = vec![1, T1_KIND];
    locator.extend_from_slice(&stray);
    files::write(sibling(&path, T1_LOCATOR), &locator).unwrap();
    let store = CountingKeyStore::new(Script::present());
    store.plant_item(&stray, [0x11; 32]);

    drop(open_on(&store, &path).unwrap());

    assert_eq!(store.calls(), vec![StoreCall::Remove(stray)]);
    assert_eq!(listed(&path), None);
    assert!(!sibling(&path, T1_LOCATOR).exists());
    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
}

/// O1 and O9 together (mutant m2, which runs a clean-up before the stale
/// locators are listed): one open asks the store once for each name the list
/// held and once for the stray it lists at this open, never twice.
#[test]
fn an_open_asks_for_each_listed_name_once_the_stray_of_this_open_included() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let pending = leave_pending_entries(&path, 1);
    drop(create_choosing_on(
        &pending,
        &path,
        FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
    ));
    assert_eq!(kind_on_disk(&path), T2_KIND);
    let inherited = listed(&path).unwrap();
    let stray = CountingKeyStore::name(7);
    let mut locator = vec![1, T1_KIND];
    locator.extend_from_slice(&stray);
    files::write(sibling(&path, T1_LOCATOR), &locator).unwrap();
    let store = CountingKeyStore::new(answering_pending());

    drop(open_on(&store, &path).unwrap());

    let mut asked = inherited;
    asked.push(stray);
    for name in &asked {
        assert_eq!(
            store.count(|call| *call == StoreCall::Remove(name.clone())),
            1,
            "one removal asked per name"
        );
    }
    assert_eq!(store.count(is_remove), asked.len(), "and no other name");
}

#[test]
fn an_open_with_no_attempt_list_asks_the_store_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    drop(t2_profile(&path));
    let store = CountingKeyStore::new(Script::present());

    drop(open_on(&store, &path).unwrap());

    assert_eq!(store.calls(), Vec::<StoreCall>::new());
}

#[test]
fn a_t2_profile_with_an_inherited_list_is_cleaned_through_the_os_keychain_source() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let pending = leave_pending_entries(&path, 2);
    let left = listed(&path).unwrap();
    drop(create_choosing_on(
        &pending,
        &path,
        FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
    ));
    assert_eq!(kind_on_disk(&path), T2_KIND);
    let store = CountingKeyStore::new(Script::present());

    drop(open_on(&store, &path).unwrap());

    let removed: Vec<StoreCall> = left.into_iter().map(StoreCall::Remove).collect();
    assert!(removed.iter().all(|call| store.calls().contains(call)));
    assert_eq!(listed(&path), None);
}

#[test]
fn a_refused_open_runs_no_clean_up() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let _pending = leave_pending_entries(&path, 1);
    drop(t2_profile(&path));
    let list_before = std::fs::read(sibling(&path, ATTEMPT_LIST)).unwrap();
    let store = CountingKeyStore::new(Script::present());

    let wrong_password = with_key_store(&store, || {
        Profile::open_existing_in(&path, b"another password", &ProfileEnvironment::for_open())
    });
    let other_account = with_key_store(&store, || {
        Profile::open_or_create(&path, PASSWORD.as_bytes(), OTHER_SEED)
    });

    assert!(wrong_password.is_err());
    assert!(matches!(other_account, Err(ProfileError::AccountMismatch)));
    assert_eq!(store.count(is_remove), 0);
    assert_eq!(
        std::fs::read(sibling(&path, ATTEMPT_LIST)).unwrap(),
        list_before
    );
}

#[test]
fn a_clean_up_failure_never_fails_the_open() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let _pending = leave_pending_entries(&path, 1);
    drop(t2_profile(&path));
    let mut failing = Script::present();
    failing.removals = vec![Err(LOCKED)];
    let store = CountingKeyStore::new(failing);

    // The first handle holds the profile lock: it is dropped before the second open.
    let opened = open_on(&store, &path).map(drop);
    files::write(sibling(&path, ATTEMPT_LIST), b"not a list").unwrap();
    let over_a_damaged_list = open_on(&store, &path);

    assert!(opened.is_ok());
    assert!(
        over_a_damaged_list.is_ok(),
        "{:?}",
        over_a_damaged_list.as_ref().err()
    );
    assert_eq!(store.count(is_remove), 1, "the first error stops the run");
}

#[test]
fn a_refused_t1_open_runs_no_clean_up() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = leave_pending_entries(&path, 1);
    store.set_script(answering_pending());
    drop(create_on(&store, &path).unwrap());
    let name = t1_name_on_disk(&path);
    let list_before = std::fs::read(sibling(&path, ATTEMPT_LIST)).unwrap();
    let removals_before = store.count(is_remove);

    store.overwrite_item(&name, [0x5a; 32]);
    let wrong_factor = open_on(&store, &path);

    assert!(matches!(
        wrong_factor,
        Err(ProfileError::Protection(ProtectionCause(
            LocalProtectionError::WrongPasswordOrFactor
        )))
    ));
    assert_eq!(store.count(is_remove), removals_before);
    assert_eq!(
        std::fs::read(sibling(&path, ATTEMPT_LIST)).unwrap(),
        list_before
    );
}

/// The store refuses the key to another build but would delete the item for it
/// (ADR 0008 section 2.3 rule 7 (b)), so no entry of a profile asks for a removal
/// after such a refusal, not even of the other name on the list.
#[test]
fn a_key_refused_to_this_build_is_never_removed_by_a_retry_or_a_new_account() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = leave_pending_entries(&path, 1);
    store.set_script(answering_pending());
    drop(create_on(&store, &path).unwrap());
    assert_eq!(kind_on_disk(&path), T1_KIND);
    assert_eq!(listed(&path).map(|names| names.len()), Some(1));
    let mut another_build = Script::present();
    another_build.read_back = Some(FactorSourceError::Temporary(
        TemporaryReason::PermissionDenied,
    ));
    another_build.removals = vec![Ok(Removal::Deleted); 64];
    store.set_script(another_build);
    let (files, items) = (files_of(directory.path()), store.item_names());
    let removals_before = store.count(is_remove);

    let refused = [
        open_on(&store, &path),
        open_on(&store, &path),
        create_on(&store, &path),
    ];
    let seed = crate::test_support::seed::from_provisioning(SEED).unwrap();
    let new_account = with_key_store(&store, || {
        Profile::create_with_seed_as_device(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            DeviceId::new(2).unwrap(),
            &ProfileEnvironment::for_open(),
        )
    });

    for refusal in refused {
        assert_eq!(
            refusal.err().and_then(|error| error.unlock_refusal()),
            Some(UnlockRefusal::KeyOfAnotherBuild)
        );
    }
    assert!(
        matches!(new_account, Err(ProfileError::AlreadyExists)),
        "{:?}",
        new_account.err()
    );
    assert_eq!(store.count(is_remove), removals_before);
    assert_eq!(store.item_names(), items);
    assert_eq!(files_of(directory.path()), files);
}

#[test]
fn a_clean_up_failure_warns_only_the_class_and_the_counts() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let pending = leave_pending_entries(&path, 1);
    let name = listed(&path).unwrap().remove(0);
    drop(t2_profile(&path));
    let mut failing = Script::present();
    failing.removals = vec![Err(LOCKED)];
    pending.set_script(failing);
    let capture = Capture::install();

    // The first handle holds the profile lock: it is dropped before the second open.
    let opened = open_on(&pending, &path).map(drop);
    files::write(sibling(&path, ATTEMPT_LIST), b"not a list").unwrap();
    let over_a_damaged_list = open_on(&pending, &path);

    assert!(opened.is_ok());
    assert!(
        over_a_damaged_list.is_ok(),
        "{:?}",
        over_a_damaged_list.as_ref().err()
    );
    let warnings = capture.warnings();
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    capture.assert_prints_none_of(&item_name_watch(&name));
    capture.assert_prints_none_of(&profile_secrets());
    for warning in &warnings {
        assert!(!warning.contains("pigeon-swarm-t1"), "{warning}");
        assert!(!warning.contains('/'), "{warning}");
    }
}

/// ADR 0008 section 2.10: the warning of a failed clean-up names the class and the
/// counts only. A T1 profile has the item name live in its locator, so a warning
/// that holds the name in any form (UTF-8, hex, decimal bytes), whole or cut to
/// its first bytes, is refused.
#[test]
fn a_clean_up_failure_on_a_t1_profile_warns_without_the_item_name_in_any_form() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    drop(create_on(&store, &path).unwrap());
    let name = created_name(&store);
    files::write(sibling(&path, ATTEMPT_LIST), b"not a list").unwrap();
    let capture = Capture::install();

    let opened = open_on(&store, &path);

    assert!(opened.is_ok(), "{:?}", opened.as_ref().err());
    assert_eq!(capture.warnings().len(), 1, "{:?}", capture.warnings());
    capture.assert_prints_none_of(&item_name_watch(&name));
}

#[test]
fn the_open_clean_up_never_asks_available() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let _pending = leave_pending_entries(&path, 1);
    drop(t2_profile(&path));
    let store = CountingKeyStore::new(Script::answering(Availability::Absent));

    drop(open_on(&store, &path).unwrap());

    assert_eq!(store.count(is_available), 0);
    assert_eq!(
        store.count(is_remove),
        1,
        "Absent is not asked: the list is cleaned"
    );
}

#[test]
fn the_clean_up_counts_per_flow() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    // One entry the store keeps answering AbsentPending for: each run asks it once.
    let pending = leave_pending_entries(&path, 1);
    let runs = || pending.count(is_remove);
    let at_start = runs();

    let mut answering = Script::present();
    answering.removals = vec![Ok(Removal::AbsentPending); 64];
    pending.set_script(answering);
    let created = create_on(&pending, &path).unwrap();
    let after_t1_creation = runs();
    let authorized = with_key_store(&pending, || created.authorize(PASSWORD.as_bytes()));
    let after_authorize = runs();
    drop(created);
    drop(open_on(&pending, &path).unwrap());
    let after_open = runs();

    assert!(authorized.is_ok());
    assert_eq!(
        after_t1_creation - at_start,
        1,
        "T1 creation: one run before the record"
    );
    assert_eq!(after_authorize, after_t1_creation, "authorize: none");
    assert_eq!(after_open - after_authorize, 1, "open: one");
}

#[test]
fn a_t1_creation_cleans_the_inherited_list_before_it_records() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let _pending = leave_pending_entries(&path, 1);
    let inherited = listed(&path).unwrap().remove(0);
    let store = CountingKeyStore::new(Script::present());

    drop(create_on(&store, &path).unwrap());

    let calls = store.calls();
    let removed = calls
        .iter()
        .position(|call| *call == StoreCall::Remove(inherited.clone()))
        .unwrap();
    let prepared = calls.iter().position(is_prepare).unwrap();
    assert!(removed < prepared, "clean-up, then prepare");
    assert_eq!(listed(&path), None);
}

#[test]
fn a_t2_creation_asks_no_removal() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let _pending = leave_pending_entries(&path, 1);
    let store = CountingKeyStore::new(Script::answering(Availability::Absent));

    let created = create_on(&store, &path).unwrap();

    assert_eq!(created.protection().level(), ProtectionLevel::PasswordOnly);
    assert_eq!(store.calls(), vec![StoreCall::Available]);
}

#[test]
fn a_full_list_the_clean_up_cannot_empty_is_temporary_and_the_choice_gives_t2() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let pending = leave_pending_entries(&path, 8);
    let mut answering = Script::present();
    answering.removals = vec![Ok(Removal::AbsentPending); 64];
    pending.set_script(answering);

    let refused = create_on(&pending, &path).err().unwrap();
    let chosen = create_choosing_on(
        &pending,
        &path,
        FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
    );

    assert!(matches!(
        refused,
        ProfileError::KeyStoreSetUp(SetUpRefusal::AttemptListFull)
    ));
    assert_eq!(refused.key_store_class(), Some(KeyStoreClass::Temporary));
    assert_eq!(
        chosen.unwrap().protection().level(),
        ProtectionLevel::PasswordOnly
    );
    assert_eq!(listed(&path).map(|names| names.len()), Some(8));
}

#[test]
fn a_failed_t1_creation_asks_the_store_no_removal_from_the_sdk() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());

    let failed = create_over(
        &store,
        &path,
        &Forwarding(OneWriteFails::new(Failure::KeyFile)),
    );

    assert!(failed.is_err());
    assert_eq!(store.count(is_remove), 0);
    assert_eq!(
        store.item_names().len(),
        1,
        "the entry names it for the next clean-up"
    );
}

/// R1: a recovery whose registration failed discards its new T1 profile
/// (`recovery::discard`): the store is asked to remove exactly the name the
/// creation made, the attempt list ends absent and no T1 locator stays, so no
/// item is left that no file names.
#[test]
fn a_discarded_t1_recovery_leaves_no_unnamed_item() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let seed = crate::test_support::seed::from_provisioning(SEED).unwrap();
    let recovered = with_key_store(&store, || {
        Profile::create_with_seed_as_device(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            DeviceId::new(2).unwrap(),
            &crate::profile::environment::ProfileEnvironment::for_open(),
        )
    })
    .unwrap();
    let name = created_name(&store);

    crate::recovery::discard::discard_through(
        recovered,
        &PlatformFiles,
        &T1Store::for_a_test(Box::new(store.clone())),
    );

    let removed: Vec<StoreCall> = store
        .calls()
        .into_iter()
        .filter(|call| matches!(call, StoreCall::Remove(_)))
        .collect();
    assert_eq!(removed, vec![StoreCall::Remove(name)]);
    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
    assert!(!sibling(&path, ATTEMPT_LIST).exists(), "the list is absent");
    assert!(!sibling(&path, T1_LOCATOR).exists(), "no T1 locator stays");
    assert!(!path.exists(), "the database is gone");
}

/// O8: a handle that holds no profile lock (the play of a second process in a
/// unit test) cleans nothing at its open: the store is asked no removal and the
/// attempt list stays as it was.
#[test]
fn a_handle_without_the_lock_cleans_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let _pending = leave_pending_entries(&path, 1);
    drop(t2_profile(&path));
    let list_before = std::fs::read(sibling(&path, ATTEMPT_LIST)).unwrap();
    let store = CountingKeyStore::new(Script::present());

    let shared = Profile::sharing_the_file(|| open_on(&store, &path));

    assert!(shared.is_ok());
    assert_eq!(store.count(is_remove), 0);
    assert_eq!(
        std::fs::read(sibling(&path, ATTEMPT_LIST)).unwrap(),
        list_before
    );
}
