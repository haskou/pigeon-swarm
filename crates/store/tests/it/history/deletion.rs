// SPDX-License-Identifier: AGPL-3.0-only
//! A conversation and a profile take their history with them: deleting a
//! conversation removes every row of that account in chunks and leaves every
//! other account whole; removing a profile removes the database file.

use pigeon_crypto::local_protection::database_key::DatabaseKey;
use pigeon_store::database::Database;
use pigeon_store::error::StoreError;
use pigeon_store::history::MAX_PAGE_ROWS;
use pigeon_store::key_files::{PlatformFiles, ProfileRemoved};

use super::support::{account_a, account_b, delete_conversation, read, send_all, texts};
use crate::key_file_removal::support::fixtures::{DELETED, Profile as RemovedProfile};
use crate::key_file_removal::support::log::Log;
use crate::key_file_removal::support::store::{Store, remove};
use crate::shared::{Profile, real_keys};

/// The names of the history rows of the database.
fn rows(database: &Database) -> Vec<String> {
    database.names_with_prefix("history.").unwrap()
}

#[test]
fn deleting_a_conversation_of_several_chunks_removes_every_row_and_its_counter() {
    let profile = Profile::new();
    let database = &profile.database;
    let long: Vec<String> = (0..=MAX_PAGE_ROWS * 2).map(|n| format!("a{n}")).collect();
    let borrowed: Vec<&str> = long.iter().map(String::as_str).collect();
    send_all(database, &account_a(), &borrowed);
    send_all(database, &account_b(), &["b0", "b1", "b2"]);
    let of_b = rows(database).len() - (2 * long.len() + 1);
    assert_eq!(
        of_b, 8,
        "three messages, their three pointers and a counter of account B, and the total"
    );

    database
        .transaction(|transaction| delete_conversation(transaction, &account_a()))
        .unwrap();

    assert_eq!(
        rows(database).len(),
        8,
        "only account B's rows, their pointers and the total are left"
    );
    assert!(
        read(database, &account_a(), None, 50)
            .unwrap()
            .messages()
            .is_empty()
    );
    assert_eq!(
        texts(&read(database, &account_b(), None, 50).unwrap()),
        ["b2", "b1", "b0"]
    );
}

#[test]
fn deleting_exactly_one_chunk_and_one_message_more_both_remove_everything() {
    for count in [MAX_PAGE_ROWS, MAX_PAGE_ROWS + 1] {
        let profile = Profile::new();
        let database = &profile.database;
        let texts_of: Vec<String> = (0..count).map(|n| format!("m{n}")).collect();
        let borrowed: Vec<&str> = texts_of.iter().map(String::as_str).collect();
        send_all(database, &account_a(), &borrowed);

        database
            .transaction(|transaction| delete_conversation(transaction, &account_a()))
            .unwrap();

        assert!(rows(database).is_empty(), "{count} messages");
    }
}

#[test]
fn a_conversation_written_again_after_a_delete_starts_at_its_first_message() {
    let profile = Profile::new();
    let database = &profile.database;
    send_all(database, &account_a(), &["old 0", "old 1"]);
    database
        .transaction(|transaction| delete_conversation(transaction, &account_a()))
        .unwrap();

    send_all(database, &account_a(), &["new"]);

    let page = read(database, &account_a(), None, 50).unwrap();
    assert_eq!(texts(&page), ["new"]);
    assert_eq!(page.next(), None);
}

#[test]
fn a_delete_that_the_caller_rolls_back_leaves_the_conversation_whole() {
    let profile = Profile::new();
    let database = &profile.database;
    send_all(database, &account_a(), &["m0", "m1"]);

    let result = database.transaction(|transaction| {
        delete_conversation(transaction, &account_a())?;
        Err::<(), _>(StoreError::StorageMissingOrPresent)
    });

    assert_eq!(result, Err(StoreError::StorageMissingOrPresent));
    assert_eq!(
        texts(&read(database, &account_a(), None, 50).unwrap()),
        ["m1", "m0"]
    );
}

/// A real database with history rows at the place of a profile that has its key
/// files; the profile is removed through the real file system.
#[test]
fn removing_a_profile_removes_its_history_with_the_database_file() {
    let profile = RemovedProfile::t1(1);
    let (_, key, _): (_, DatabaseKey, _) = real_keys("history removal test password");
    let database = Database::create(&profile.database, &key).unwrap();
    send_all(&database, &account_a(), &["private", "text"]);
    drop(database);
    let reopened = Database::open(&profile.database, &key).unwrap();
    assert_eq!(
        texts(&read(&reopened, &account_a(), None, 50).unwrap()),
        ["text", "private"]
    );
    drop(reopened);
    let log = Log::default();
    let store = Store::present(&log, &[DELETED]);

    assert_eq!(
        remove(&profile, &PlatformFiles, &store),
        Ok(ProfileRemoved::Complete)
    );

    assert!(!profile.database.exists(), "the database file is gone");
    assert_eq!(
        Database::open(&profile.database, &key).err(),
        Some(StoreError::StorageMissingOrPresent)
    );
}

#[test]
fn every_generic_delete_refuses_a_history_name_and_leaves_the_conversation_whole() {
    let profile = Profile::new();
    let database = &profile.database;
    let account = account_a();
    send_all(database, &account, &["one", "two"]);
    let hex = pigeon_crypto::hex::encode(account.as_bytes());
    let message = format!("history.v1.{hex}.m.{:016x}", 0);
    let counter = format!("history.v1.n.{hex}");
    let total = "history.v1.total".to_owned();
    let id = read(database, &account, None, 1).unwrap().messages()[0].id();
    let pointer = format!("history.v1.i.{}", pigeon_crypto::hex::encode(id.as_bytes()));

    for name in [&message, &counter, &total, &pointer] {
        assert_eq!(
            database.delete(name),
            Err(StoreError::ReservedRecordName),
            "{name}"
        );
        assert_eq!(
            database.transaction(|transaction| transaction.delete(name)),
            Err(StoreError::ReservedRecordName),
            "{name}"
        );
        assert_eq!(
            database.transaction(|transaction| transaction.delete_if_present(name, "other")),
            Err(StoreError::ReservedRecordName),
            "{name}"
        );
    }

    assert_eq!(
        texts(&read(database, &account, None, 5).unwrap()),
        ["two", "one"]
    );
}

#[test]
fn a_refused_write_to_the_counter_leaves_the_conversation_readable() {
    let profile = Profile::new();
    let account = account_a();
    send_all(&profile.database, &account, &["real"]);
    let counter = format!(
        "history.v1.n.{}",
        pigeon_crypto::hex::encode(account.as_bytes())
    );

    assert_eq!(
        profile.database.put(&counter, &[0; 8]),
        Err(StoreError::ReservedRecordName)
    );

    assert_eq!(
        texts(&read(&profile.database, &account, None, 5).unwrap()),
        ["real"]
    );
}
