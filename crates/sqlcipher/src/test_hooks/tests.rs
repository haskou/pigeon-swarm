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

/// The failed copy is the file with one byte flipped, in the middle of the
/// root page of `records` (not page 1), written through the caller's writer
/// beside the database: a connect on it succeeds, a read of `records` fails.
#[test]
fn a_failed_copy_flips_one_byte_of_the_root_page_of_records() {
    let profile = Profile::new("test hooks failed copy unit test password");
    let root = profile
        .connect()
        .query_for_a_test(ROOT_OF_RECORDS, &[])
        .expect("root page");
    let [row] = root.as_slice() else {
        panic!("one root page: {root:?}");
    };
    let [TestValue::Integer(root)] = row.as_slice() else {
        panic!("a page number: {row:?}");
    };
    let page = usize::try_from(*root).expect("page number");
    assert!(page > 1, "the root of records is page {page}");

    let failed = failed_copy_for_a_test(&profile.path, &profile.key, |failed, bytes| {
        pigeon_test_support::files::write(failed, bytes)
    })
    .expect("the failed copy");

    assert_eq!(failed, profile.directory.path().join(FAILED_COPY_FILE));
    let (original, copy) = (
        std::fs::read(&profile.path).expect("the original"),
        std::fs::read(&failed).expect("the copy"),
    );
    let changed: Vec<usize> = (0..original.len())
        .filter(|&index| original[index] != copy[index])
        .collect();
    let flipped = (page - 1) * PAGE_SIZE + PAGE_SIZE / 2;
    assert_eq!(changed, [flipped]);
    assert_eq!(
        copy[flipped],
        original[flipped] ^ 0x01,
        "the low bit flipped"
    );
    assert_eq!(original.len(), copy.len());
    let backend =
        SqlCipherBackend::connect(&failed, &profile.key, Tables::Require).expect("connect");
    assert_eq!(
        backend.scan_set().err(),
        Some(BackendError::ContainerAuthentication)
    );
}

/// A refusal of the caller's writer is the error of the hook.
#[test]
fn a_failed_copy_returns_the_error_of_the_writer() {
    let profile = Profile::new("test hooks failed writer unit test password");
    let refused = failed_copy_for_a_test(&profile.path, &profile.key, |_, _| {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    })
    .err()
    .map(|error| error.kind());
    assert_eq!(refused, Some(io::ErrorKind::PermissionDenied));
    assert_eq!(
        entries(profile.directory.path()),
        [DATABASE_FILE.to_owned()].into()
    );
}
