// SPDX-License-Identifier: AGPL-3.0-only
//! The order of the T1 set-up and the state each crash point c1 to c5 leaves behind.

use super::*;
use crate::error::StoreCause;

#[test]
fn a_crash_after_the_record_before_create_item_leaves_a_listed_name_and_no_item() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let mut script = Script::present();
    script.crash = Some(Crash::BeforeTheItem);
    let store = CountingKeyStore::new(script);

    crash_a_creation(&store, &path);
    let name = created_name(&store);
    // The record was durable before the store was asked (K11).
    assert_eq!(listed(&path), Some(vec![name.clone()]));
    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
    let mut later = Script::present();
    later.removals = vec![Ok(Removal::AbsentPending)];
    store.set_script(later);
    clean_up_at(&store, &path);
    assert_eq!(
        listed(&path),
        Some(vec![name.clone()]),
        "AbsentPending keeps it"
    );
    let mut final_answer = Script::present();
    final_answer.removals = vec![Ok(Removal::AbsentFinal)];
    store.set_script(final_answer);
    clean_up_at(&store, &path);
    assert_eq!(listed(&path), None, "AbsentFinal retires it");
}

#[test]
fn a_create_item_without_a_reply_leaves_an_item_the_next_clean_up_deletes() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let mut script = Script::present();
    script.crash = Some(Crash::BeforeTheReply);
    let store = CountingKeyStore::new(script);

    crash_a_creation(&store, &path);
    let name = created_name(&store);
    assert_eq!(store.item_names(), vec![name.clone()]);
    store.set_script(Script::present());
    clean_up_at(&store, &path);

    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
    assert_eq!(listed(&path), None);
    assert_eq!(store.count(is_remove), 1);
    assert!(store.calls().contains(&StoreCall::Remove(name)));
}

#[test]
fn a_crash_after_create_before_the_wrap_leaves_an_item_the_next_clean_up_deletes() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let mut script = Script::present();
    script.crash = Some(Crash::AtTheReadBack);
    let store = CountingKeyStore::new(script);

    crash_a_creation(&store, &path);
    let name = created_name(&store);
    assert!(!sibling(&path, KEY_FILE).exists());
    store.set_script(Script::present());
    clean_up_at(&store, &path);

    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
    assert_eq!(listed(&path), None);
    assert!(store.calls().contains(&StoreCall::Remove(name)));
}

#[test]
fn a_durable_wrap_with_its_name_still_listed_is_dropped_without_a_call() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let files = Forwarding(OneWriteFails::new(Failure::Retire));

    drop(create_over(&store, &path, &files).unwrap());
    let name = created_name(&store);
    assert_eq!(
        listed(&path),
        Some(vec![name.clone()]),
        "the retire write failed"
    );
    let reopened = open_on(&store, &path).unwrap();

    assert_eq!(
        reopened.key_protection().unwrap(),
        KeyProtection::OsKeychain
    );
    assert_eq!(
        store.count(is_remove),
        0,
        "a live name is dropped, never removed"
    );
    assert_eq!(listed(&path), None);
    assert_eq!(store.item_names(), vec![name]);
}

#[test]
fn a_failed_rollback_removal_is_finished_by_the_next_clean_up() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let mut script = Script::present();
    script.read_back = Some(FactorSourceError::Temporary(TemporaryReason::AdapterFault));
    script.removals = vec![Err(LOCKED)];
    let store = CountingKeyStore::new(script);

    assert!(create_on(&store, &path).is_err());
    let name = created_name(&store);
    assert_eq!(store.item_names(), vec![name.clone()], "the undo failed");
    store.set_script(Script::present());
    clean_up_at(&store, &path);

    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
    assert_eq!(listed(&path), None);
}

#[test]
fn a_failed_locator_or_key_file_write_keeps_the_entry_and_the_sdk_removes_nothing() {
    for files in [
        Forwarding(OneWriteFails::new(Failure::Locator)),
        Forwarding(OneWriteFails::new(Failure::KeyFile)),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let path = database_path(&directory);
        let store = CountingKeyStore::new(Script::present());

        let failed = create_over(&store, &path, &files);
        let name = created_name(&store);

        assert!(matches!(
            failed,
            Err(ProfileError::Store(StoreCause(StoreError::Io(_))))
        ));
        assert_eq!(store.count(is_remove), 0, "the sdk removes nothing");
        assert_eq!(listed(&path), Some(vec![name.clone()]));
        clean_up_at(&store, &path);
        assert_eq!(
            store.item_names(),
            Vec::<Vec<u8>>::new(),
            "the next clean-up deletes it"
        );
        assert_eq!(listed(&path), None);
    }
}

/// A T1 key file linked beside the staging database of its creation, whose write
/// then reports a failure, is the leftover of that creation (spec section
/// 3.15.7, *Order*): the error arm clears it with its locator and the staging
/// database, lists its name with origin `0x02`, and the clean-up after the
/// clearing removes exactly that item, so the path is free for the next creation.
#[test]
fn a_key_file_linked_whose_write_reports_failure_is_cleared_and_its_item_removed_by_the_clean_up() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let files = Forwarding(OneWriteFails::new(Failure::KeyFileAfterTheLink));

    let failed = create_over(&store, &path, &files);
    let name = created_name(&store);

    assert!(matches!(
        failed,
        Err(ProfileError::Store(StoreCause(StoreError::Io(_))))
    ));
    for suffix in [KEY_FILE, T1_LOCATOR, ".creating"] {
        assert!(!sibling(&path, suffix).exists(), "{suffix} is gone");
    }
    let removed: Vec<StoreCall> = store.calls().into_iter().filter(is_remove).collect();
    assert_eq!(removed, vec![StoreCall::Remove(name)], "only its own item");
    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
    assert_eq!(listed(&path), None, "its entry is retired");
}
