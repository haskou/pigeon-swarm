// SPDX-License-Identifier: AGPL-3.0-only
//! Every read and change of a row refuses a row that does not match its tag,
//! and changes nothing then (ADR 0002 section 2.12). A raw SQL statement on
//! the keyed connection (the planting hooks of `pigeon-sqlcipher`) stands in
//! for a page put back from an older copy: it changes the stored row without
//! the record keys.

use pigeon_sqlcipher::TestValue;

use super::super::{Database, RawRecords};
use crate::error::StoreError;
use crate::test_fixture::real_keys;
use pigeon_crypto::local_protection::database_key::DatabaseKey;

/// The record the operations work on, the one a guarded delete requires, and
/// a third one whose genuine row is copied over the target in the rename case.
const TARGET: &str = "target";
const REQUIRED: &str = "required";
const OTHER: &str = "other";
const CURRENT: &[u8] = b"the current value";

/// A database with the three records, and its directory.
struct Fixture {
    _directory: tempfile::TempDir,
    database: Database,
}

fn fixture(key: &DatabaseKey) -> Fixture {
    let directory = tempfile::tempdir().expect("tempdir");
    let database = Database::create(&directory.path().join("profile.db"), key).expect("create");
    database.put(TARGET, CURRENT).expect("put");
    database.put(REQUIRED, b"the successor").expect("put");
    database.put(OTHER, b"another value").expect("put");
    Fixture {
        _directory: directory,
        database,
    }
}

/// `(seq, tag, value)` of the row `name`, as stored.
type RawRow = (i64, Vec<u8>, Vec<u8>);

/// The text value `text` of a planted statement.
fn text(text: &str) -> TestValue {
    TestValue::Text(text.to_owned())
}

fn raw_row(database: &Database, name: &str) -> Option<RawRow> {
    let rows = database
        .sqlcipher()
        .query_for_a_test(
            "SELECT seq, tag, value FROM records WHERE name = ?1",
            &[text(name)],
        )
        .expect("row");
    rows.into_iter().next().map(|row| match row.as_slice() {
        [
            TestValue::Integer(seq),
            TestValue::Blob(tag),
            TestValue::Blob(value),
        ] => (*seq, tag.clone(), value.clone()),
        other => panic!("not a stored row: {other:?}"),
    })
}

/// `(writes, sum)` of the head row, as stored.
fn raw_head(database: &Database) -> (i64, Vec<u8>) {
    let rows = database
        .sqlcipher()
        .query_for_a_test("SELECT writes, sum FROM record_set WHERE slot = 0", &[])
        .expect("head");
    match rows.as_slice() {
        [row] => match row.as_slice() {
            [TestValue::Integer(writes), TestValue::Blob(sum)] => (*writes, sum.clone()),
            other => panic!("not a head: {other:?}"),
        },
        other => panic!("not one head row: {other:?}"),
    }
}

/// Runs `statement` with `values` on the keyed connection, below the store.
fn raw(database: &Database, statement: &str, values: &[TestValue]) {
    database
        .sqlcipher()
        .execute_for_a_test(statement, values)
        .expect("raw statement");
}

/// The ways a row can stop matching its tag without the keys.
/// A change of the row `name` made without the record keys.
type Tamper = fn(&Database, &str);

const TAMPERS: [(&str, Tamper); 5] = [
    ("changed value", |database, name| {
        raw(
            database,
            "UPDATE records SET value = ?2 WHERE name = ?1",
            &[text(name), TestValue::Blob(b"the currenT value".to_vec())],
        );
    }),
    ("changed sequence number", |database, name| {
        raw(
            database,
            "UPDATE records SET seq = seq + 1 WHERE name = ?1",
            &[text(name)],
        );
    }),
    ("changed tag", |database, name| {
        let (_, mut tag, _) = raw_row(database, name).expect("row");
        tag[0] ^= 1;
        raw(
            database,
            "UPDATE records SET tag = ?2 WHERE name = ?1",
            &[text(name), TestValue::Blob(tag)],
        );
    }),
    ("another record's row under this name", |database, name| {
        raw(
            database,
            "UPDATE records SET (seq, tag, value) = \
             (SELECT seq, tag, value FROM records WHERE name = ?2) WHERE name = ?1",
            &[text(name), text(OTHER)],
        );
    }),
    ("a tag of 31 bytes", |database, name| {
        raw(database, "PRAGMA ignore_check_constraints = ON", &[]);
        raw(
            database,
            "UPDATE records SET tag = substr(tag, 1, 31) WHERE name = ?1",
            &[text(name)],
        );
    }),
];

/// An operation on the row `name`, as the error it returns.
type Operation = fn(&Database, &str) -> Option<StoreError>;

const OPERATIONS: [(&str, Operation); 9] = [
    ("get", |database, name| database.get(name).err()),
    ("put", |database, name| database.put(name, b"new").err()),
    ("put_if_absent", |database, name| {
        database.put_if_absent(name, b"new").err()
    }),
    ("replace_if", |database, name| {
        database.replace_if(name, CURRENT, b"new").err()
    }),
    ("delete", |database, name| database.delete(name).err()),
    ("delete_if_present of the row", |database, name| {
        database
            .transaction(|transaction| transaction.delete_if_present(name, REQUIRED))
            .err()
    }),
    (
        "delete_if_present with the row required",
        |database, name| {
            database
                .transaction(|transaction| transaction.delete_if_present(OTHER, name))
                .err()
        },
    ),
    ("delete_name_range over the row", |database, name| {
        database
            .transaction(|transaction| transaction.delete_name_range(name, &format!("{name}~")))
            .err()
    }),
    ("read_name_range over the row", |database, name| {
        RawRecords::read_name_range(database, name, &format!("{name}~")).err()
    }),
];

#[test]
fn every_operation_refuses_a_row_that_does_not_match_its_tag_and_changes_nothing() {
    let (_, key, _) = real_keys("record tag unit test password");
    for (tamper_label, tamper) in TAMPERS {
        for (operation_label, operation) in OPERATIONS {
            let what = format!("{operation_label} after {tamper_label}");
            let fixture = fixture(&key);
            let database = &fixture.database;
            tamper(database, TARGET);
            let (row, other, head) = (
                raw_row(database, TARGET),
                raw_row(database, OTHER),
                raw_head(database),
            );
            assert_eq!(
                operation(database, TARGET),
                Some(StoreError::RecordAuthentication),
                "{what}"
            );
            assert_eq!(
                raw_row(database, TARGET),
                row,
                "{what}: the row is unchanged"
            );
            assert_eq!(
                raw_row(database, OTHER),
                other,
                "{what}: no other row changed"
            );
            assert_eq!(raw_head(database), head, "{what}: the head is unchanged");
        }
    }
}

/// The positive twin: on untampered rows every operation succeeds, and the
/// file still opens (the head follows every change).
#[test]
fn every_operation_succeeds_on_genuine_rows_and_the_file_opens_after_it() {
    let (_, key, _) = real_keys("record tag unit test password");
    for (operation_label, operation) in OPERATIONS {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db");
        let database = Database::create(&path, &key).expect("create");
        database.put(TARGET, CURRENT).expect("put");
        database.put(REQUIRED, b"the successor").expect("put");
        database.put(OTHER, b"another value").expect("put");
        assert_eq!(operation(&database, TARGET), None, "{operation_label}");
        drop(database);
        assert!(
            Database::open(&path, &key).is_ok(),
            "{operation_label}: the file opens"
        );
    }
}

/// Each write takes a new sequence number, so the same value written twice
/// gets a new tag, and the head counts the writes.
#[test]
fn writing_the_same_value_twice_changes_the_sequence_number_and_the_tag() {
    let (_, key, _) = real_keys("record tag unit test password");
    let fixture = fixture(&key);
    let database = &fixture.database;
    let (first_sequence, first_tag, _) = raw_row(database, TARGET).expect("row");
    database.put(TARGET, CURRENT).expect("put");
    let (second_sequence, second_tag, value) = raw_row(database, TARGET).expect("row");
    assert_eq!(value, CURRENT);
    assert_eq!(first_sequence, 2, "the format record is write 1");
    assert_eq!(
        second_sequence, 5,
        "the format record and three puts before it"
    );
    assert_ne!(first_tag, second_tag);
    assert_eq!(raw_head(database).0, 5, "the head counts every write");
}

/// No-op paths change nothing: a `put_if_absent` that finds a row and a
/// `replace_if` that finds another value leave the row and the head as they
/// were.
#[test]
fn a_put_if_absent_hit_and_a_lost_compare_and_swap_change_nothing() {
    let (_, key, _) = real_keys("record tag unit test password");
    let fixture = fixture(&key);
    let database = &fixture.database;
    let (row, head) = (raw_row(database, TARGET), raw_head(database));
    assert_eq!(database.put_if_absent(TARGET, b"new"), Ok(false));
    assert_eq!(
        database.replace_if(TARGET, b"not the value", b"new"),
        Ok(false)
    );
    assert_eq!(database.replace_if("missing", CURRENT, b"new"), Ok(false));
    assert_eq!(raw_row(database, TARGET), row);
    assert_eq!(raw_head(database), head);
}

/// The range read returns the rows from the first name up to, not including,
/// the end name, in name order, each with its value.
#[test]
fn a_range_read_returns_the_rows_between_its_bounds_in_name_order() {
    let (_, key, _) = real_keys("record tag unit test password");
    let fixture = fixture(&key);
    let database = &fixture.database;
    for name in ["r-a", "r-b", "r-c", "r-d"] {
        database.put(name, name.as_bytes()).expect("put");
    }

    let rows = RawRecords::read_name_range(database, "r-b", "r-d").expect("range");

    let names: Vec<&str> = rows.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["r-b", "r-c"]);
    assert_eq!(rows[1].1.as_slice(), b"r-c");
    let reversed = RawRecords::read_name_range(database, "r-d", "r-b").expect("reversed");
    assert_eq!(reversed.len(), 0, "a reversed range holds no row");
    let inside = database
        .transaction(|transaction| {
            transaction.put_if_absent("r-bb", b"inside")?;
            RawRecords::read_name_range(transaction, "r-b", "r-c")
        })
        .expect("range inside a transaction");
    assert_eq!(
        inside.len(),
        2,
        "a read in a transaction sees its own writes"
    );
}
