// SPDX-License-Identifier: AGPL-3.0-only
//! The seen-base-key records in a real `SQLCipher` database (Argon2id at the
//! test cost). A [`SeenBaseKey`] is built only by `pigeon-crypto` from a key
//! libsignal marked, so these tests drive the record functions behind
//! [`contains`] and [`insert_in`] with the name of a 33-byte key; the SDK tests
//! store real ones from real first messages (`profile::first_message`).

use pigeon_crypto::session::seen_base_key::BASE_KEY_BYTES;

use super::*;
use crate::error::SessionError;
use crate::test_fixture::real_keys;

/// A database under a real Argon2id root key at the test cost.
fn real_database(directory: &tempfile::TempDir) -> Database {
    let (_, database_key, _) = real_keys("seen base keys unit test password");
    Database::create(&directory.path().join("profile.db"), &database_key).expect("database")
}

/// The bytes of a serialized Curve25519 key: type byte `0x05`, then 32 bytes.
fn base_key(fill: u8) -> [u8; BASE_KEY_BYTES] {
    let mut key = [fill; BASE_KEY_BYTES];
    key[0] = 0x05;
    key
}

fn name(fill: u8) -> String {
    record_name_of(7, 9, &base_key(fill))
}

/// The value stored under `name`, if any.
fn stored(database: &Database, name: &str) -> Option<Vec<u8>> {
    database.get(name).unwrap().map(|value| value.to_vec())
}

/// Inserts `name` in a transaction of its own and returns what the insert said.
fn insert(database: &Database, name: &str) -> Result<bool, StoreError> {
    database.transaction(|transaction| insert_named(transaction, name))
}

#[test]
fn the_record_name_is_both_prekey_ids_then_the_base_key_in_lower_case_hex() {
    let mut key = [0xAB; BASE_KEY_BYTES];
    key[0] = 0x05;
    assert_eq!(
        record_name_of(0x0102_0A0B, 0xFFFF_FFFE, &key),
        format!("seen-base-key.v1.01020a0b.fffffffe.05{}", "ab".repeat(32)),
    );
}

#[test]
fn another_prekey_pair_or_another_key_is_another_name() {
    let key = base_key(1);
    let names = [
        record_name_of(7, 9, &key),
        record_name_of(8, 9, &key),
        record_name_of(7, 10, &key),
        record_name_of(7, 9, &base_key(2)),
    ];
    for (index, first) in names.iter().enumerate() {
        for second in &names[index + 1..] {
            assert_ne!(first, second);
        }
    }
}

#[test]
fn a_base_key_never_stored_is_not_seen() {
    let directory = tempfile::tempdir().unwrap();
    let database = real_database(&directory);
    assert_eq!(contains_named(&database, &name(1)), Ok(false));
}

#[test]
fn a_stored_base_key_is_seen_and_only_that_one() {
    let directory = tempfile::tempdir().unwrap();
    let database = real_database(&directory);

    assert_eq!(insert(&database, &name(1)), Ok(true));

    assert_eq!(contains_named(&database, &name(1)), Ok(true));
    assert_eq!(contains_named(&database, &name(2)), Ok(false));
    assert_eq!(stored(&database, &name(1)), Some(SEEN_RECORD.to_vec()));
}

#[test]
fn inserting_a_seen_base_key_twice_returns_false_and_writes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let database = real_database(&directory);
    assert_eq!(insert(&database, &name(1)), Ok(true));
    let names_before = database.names_with_prefix(NAME_PREFIX).unwrap();

    let second = database.transaction(|transaction| {
        let inserted = insert_named(transaction, &name(1))?;
        // A caller that is told "already stored" rolls back what it wrote
        // beside it; this write must not survive that.
        transaction.put_if_absent("seen-base-key-test.beside", &[1])?;
        // The answer of the real caller (`store_fresh_state` in the SDK).
        if inserted {
            Ok(())
        } else {
            Err(StoreError::Session(SessionError::SeenBaseKeyStored))
        }
    });

    assert_eq!(
        second,
        Err(StoreError::Session(SessionError::SeenBaseKeyStored))
    );
    assert_eq!(
        database.names_with_prefix(NAME_PREFIX).unwrap(),
        names_before
    );
    assert_eq!(stored(&database, &name(1)), Some(SEEN_RECORD.to_vec()));
    assert_eq!(database.get("seen-base-key-test.beside").unwrap(), None);
}

#[test]
fn an_insert_rolled_back_with_its_transaction_leaves_the_key_unseen() {
    let directory = tempfile::tempdir().unwrap();
    let database = real_database(&directory);

    let rolled_back = database.transaction(|transaction| {
        assert_eq!(insert_named(transaction, &name(1)), Ok(true));
        assert_eq!(contains_named(transaction, &name(1)), Ok(true));
        Err::<(), _>(StoreError::Session(SessionError::SessionRecordChanged))
    });

    assert_eq!(
        rolled_back,
        Err(StoreError::Session(SessionError::SessionRecordChanged))
    );
    assert_eq!(contains_named(&database, &name(1)), Ok(false));
}

#[test]
fn a_malformed_seen_record_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let database = real_database(&directory);
    let damaged: [&[u8]; 4] = [&[], &[2], &[FORMAT_SEEN, 0], &[0]];
    for (index, value) in damaged.into_iter().enumerate() {
        let fill = u8::try_from(index).unwrap() + 1;
        RawRecords::put(&database, &name(fill), value).unwrap();

        assert_eq!(
            contains_named(&database, &name(fill)),
            Err(StoreError::Session(SessionError::SeenBaseKeyMalformed)),
            "a damaged record is never read as not seen"
        );
        assert_eq!(
            insert(&database, &name(fill)),
            Err(StoreError::Session(SessionError::SeenBaseKeyMalformed))
        );
        assert_eq!(
            stored(&database, &name(fill)),
            Some(value.to_vec()),
            "a damaged record is never written over"
        );
    }
}

/// The rows of one prekey pair, stored in a transaction of their own.
fn store_rows(database: &Database, signed: u32, kyber: u32, fills: &[u8]) -> Vec<String> {
    let names: Vec<String> = fills
        .iter()
        .map(|fill| record_name_of(signed, kyber, &base_key(*fill)))
        .collect();
    for name in &names {
        assert_eq!(insert(database, name), Ok(true));
    }
    names
}

#[test]
fn deleting_a_pair_removes_its_rows_and_keeps_every_other_pair() {
    let directory = tempfile::tempdir().unwrap();
    let database = real_database(&directory);
    let retired = store_rows(&database, 0x0000_0007, 0x0000_0009, &[1, 2, 3]);
    // Neighbours in byte order: the same signed id, a Kyber id that extends
    // the retired one, and the ids swapped.
    let kept: Vec<String> = [(0x07, 0x0A), (0x07, 0x08), (0x09, 0x07), (0x70, 0x09)]
        .into_iter()
        .flat_map(|(signed, kyber)| store_rows(&database, signed, kyber, &[1]))
        .collect();
    let deleted = database
        .transaction(|transaction| delete_pair_named(transaction, 0x07, 0x09))
        .unwrap();

    assert_eq!(deleted, retired.len());
    for name in &retired {
        assert_eq!(contains_named(&database, name), Ok(false), "{name}");
    }
    let mut left = database.names_with_prefix(NAME_PREFIX).unwrap();
    left.sort();
    let mut expected = kept;
    expected.sort();
    assert_eq!(left, expected);
}

#[test]
fn the_rows_of_a_pair_lie_between_both_ends_of_its_range() {
    let (first, end) = pair_name_range(0x0102_0304, 0x0A0B_0C0D);
    assert_eq!(first, "seen-base-key.v1.01020304.0a0b0c0d.");
    assert_eq!(end, "seen-base-key.v1.01020304.0a0b0c0d/");
    let name = record_name_of(0x0102_0304, 0x0A0B_0C0D, &base_key(0xFF));
    assert!(first.as_str() <= name.as_str() && name.as_str() < end.as_str());
}

#[test]
fn a_pair_deletion_rolled_back_with_its_transaction_keeps_the_rows() {
    let directory = tempfile::tempdir().unwrap();
    let database = real_database(&directory);
    let rows = store_rows(&database, 7, 9, &[1, 2]);

    let rolled_back = database.transaction(|transaction| {
        assert_eq!(delete_pair_named(transaction, 7, 9), Ok(2));
        Err::<(), _>(StoreError::Session(SessionError::SessionRecordChanged))
    });

    assert!(rolled_back.is_err());
    for name in &rows {
        assert_eq!(contains_named(&database, name), Ok(true), "{name}");
    }
}

fn entry_of(fill: u8) -> BaseKeyEntry {
    BaseKeyEntry::new_for_a_test(7, 9, base_key(fill))
}

#[test]
fn an_entry_names_the_row_of_the_same_prekey_pair_and_base_key() {
    let entry = entry_of(3);
    assert_eq!(record_name_of_entry(&entry), name(3));
    let directory = tempfile::tempdir().unwrap();
    let database = real_database(&directory);
    assert_eq!(insert(&database, &name(3)), Ok(true));
    let seen = |entry: &BaseKeyEntry| database.transaction(|tx| contains_in(tx, entry));
    assert_eq!(seen(&entry), Ok(true));
    assert_eq!(seen(&entry_of(4)), Ok(false));
}

#[test]
fn deleting_listed_entries_removes_only_those_rows_and_counts_the_rows_that_were_there() {
    let directory = tempfile::tempdir().unwrap();
    let database = real_database(&directory);
    for fill in [1, 2, 3] {
        assert_eq!(insert(&database, &name(fill)), Ok(true));
    }

    let removed =
        database.transaction(|tx| delete_listed_in(tx, &[entry_of(1), entry_of(2), entry_of(9)]));

    assert_eq!(removed, Ok(2), "a row already gone is nothing to delete");
    assert_eq!(contains_named(&database, &name(1)), Ok(false));
    assert_eq!(contains_named(&database, &name(2)), Ok(false));
    assert_eq!(contains_named(&database, &name(3)), Ok(true));
    assert_eq!(database.transaction(|tx| delete_listed_in(tx, &[])), Ok(0));
}

#[test]
fn deleting_listed_entries_leaves_the_rows_of_another_prekey_pair() {
    let directory = tempfile::tempdir().unwrap();
    let database = real_database(&directory);
    let other_pair = record_name_of(8, 9, &base_key(1));
    assert_eq!(insert(&database, &name(1)), Ok(true));
    assert_eq!(insert(&database, &other_pair), Ok(true));
    let removed = database.transaction(|tx| delete_listed_in(tx, &[entry_of(1)]));
    assert_eq!(removed, Ok(1));
    assert_eq!(contains_named(&database, &other_pair), Ok(true));
}
