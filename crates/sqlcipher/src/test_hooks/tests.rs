// SPDX-License-Identifier: AGPL-3.0-only
//! The planting hooks: each value kind of a test statement round trips, the
//! hooks run on the keyed connection or on an unkeyed one from the
//! read-write opener, and the unkeyed opener keeps the limit and creates no
//! file.

use std::time::{Duration, Instant};

use rusqlite::ffi;

use super::*;
use crate::test_fixture::{DATABASE_FILE, Profile, entries};

/// Every kind of value, as a test plants it.
fn every_kind() -> [TestValue; 4] {
    [
        TestValue::Null,
        TestValue::Integer(-7),
        TestValue::Text("text".to_owned()),
        TestValue::Blob(vec![0, 1, 0xff]),
    ]
}

#[test]
fn every_kind_of_value_round_trips_through_the_keyed_connection() {
    let profile = Profile::new("test hooks unit test password");
    let backend = profile.connect();
    assert_eq!(
        backend
            .execute_for_a_test("CREATE TABLE planted (value)", &[])
            .ok(),
        Some(0)
    );
    for value in every_kind() {
        assert_eq!(
            backend
                .execute_for_a_test(
                    "INSERT INTO planted VALUES (?1)",
                    std::slice::from_ref(&value)
                )
                .ok(),
            Some(1)
        );
    }
    let read = backend
        .query_for_a_test("SELECT value FROM planted ORDER BY rowid", &[])
        .expect("read");
    assert_eq!(read, every_kind().map(|value| vec![value]).to_vec());
}

/// A real is no value the store writes: it reads back as `NULL`.
#[test]
fn a_real_reads_back_as_null() {
    let profile = Profile::new("test hooks real unit test password");
    let read = profile
        .connect()
        .query_for_a_test("SELECT 1.5, ?1", &[TestValue::Integer(3)])
        .ok();
    assert_eq!(
        read,
        Some(vec![vec![TestValue::Null, TestValue::Integer(3)]])
    );
}

#[test]
fn an_execute_counts_the_rows_it_changed() {
    let profile = Profile::new("test hooks count unit test password");
    let backend = profile.connect();
    assert!(
        backend
            .execute_for_a_test("CREATE TABLE planted (value)", &[])
            .is_ok()
    );
    assert!(
        backend
            .execute_for_a_test("INSERT INTO planted VALUES (1), (2), (3)", &[])
            .is_ok()
    );
    assert_eq!(
        backend
            .execute_for_a_test(
                "DELETE FROM planted WHERE value > ?1",
                &[TestValue::Integer(1)]
            )
            .ok(),
        Some(2)
    );
}

#[test]
fn a_pragma_reads_through_the_check() {
    let profile = Profile::new("test hooks pragma unit test password");
    assert_eq!(
        profile
            .connect()
            .pragma_for_a_test("cipher_provider")
            .ok()
            .as_deref(),
        Some("openssl")
    );
}

/// A second connection waits for the write lock of the first for the timeout
/// it was given, not the default of the driver (5 s), and then fails busy.
#[test]
fn the_busy_timeout_bounds_the_wait_for_the_lock_of_another_connection() {
    let profile = Profile::new("test hooks busy unit test password");
    let (first, second) = (profile.connect(), profile.connect());
    assert!(
        second
            .set_busy_timeout_for_a_test(Duration::from_millis(50))
            .is_ok()
    );
    assert!(first.begin().is_ok());

    let started = Instant::now();
    let refused = second.begin().err();

    assert_eq!(refused, Some(BackendError::Fault(Some(ffi::SQLITE_BUSY))));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn the_unkeyed_opener_reads_and_writes_a_plain_file() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join(DATABASE_FILE);
    pigeon_test_support::files::write(&path, []).expect("the empty file");
    let plain = open_unkeyed_for_a_test(&path).expect("open");

    assert_eq!(
        plain
            .execute_for_a_test("CREATE TABLE planted (value)", &[])
            .ok(),
        Some(0)
    );
    assert_eq!(
        plain
            .execute_for_a_test(
                "INSERT INTO planted VALUES (?1)",
                &[TestValue::Text("a".to_owned())]
            )
            .ok(),
        Some(1)
    );
    assert_eq!(
        plain
            .query_for_a_test("SELECT value FROM planted", &[])
            .ok(),
        Some(vec![vec![TestValue::Text("a".to_owned())]])
    );
}

/// The unkeyed opener is the read-write opener: it creates no missing file,
/// and its connection attaches no database.
#[test]
fn the_unkeyed_opener_creates_no_file_and_attaches_no_database() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join(DATABASE_FILE);
    assert_eq!(
        open_unkeyed_for_a_test(&path).err(),
        Some(BackendError::Fault(Some(ffi::SQLITE_CANTOPEN)))
    );
    assert!(entries(directory.path()).is_empty());

    pigeon_test_support::files::write(&path, []).expect("the empty file");
    let plain = open_unkeyed_for_a_test(&path).expect("open");
    let target = directory.path().join("plaintext.db");
    let attach = plain.execute_for_a_test(
        "ATTACH DATABASE ?1 AS plaintext KEY ''",
        &[TestValue::Text(
            target.to_str().expect("a UTF-8 path").to_owned(),
        )],
    );
    assert_eq!(
        attach.err(),
        Some(BackendError::Fault(Some(ffi::SQLITE_ERROR)))
    );
    assert_eq!(entries(directory.path()), [DATABASE_FILE.to_owned()].into());
}

/// A file keyed by the store does not read without its key.
#[test]
fn a_keyed_file_does_not_read_through_the_unkeyed_opener() {
    let profile = Profile::new("test hooks unkeyed unit test password");
    let plain = open_unkeyed_for_a_test(&profile.path).expect("open");
    assert_eq!(
        plain
            .query_for_a_test("SELECT count(*) FROM sqlite_schema", &[])
            .err(),
        Some(BackendError::Fault(Some(ffi::SQLITE_NOTADB)))
    );
}
