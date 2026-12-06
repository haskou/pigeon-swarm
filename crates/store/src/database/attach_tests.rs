// SPDX-License-Identifier: AGPL-3.0-only
//! No SQL text reaches a file outside the store's one opener (spec section
//! 3.15.7), on a file connection or an in-memory one. `ATTACH DATABASE`, `VACUUM INTO` and `VACUUM` each attach a second
//! database, and `ATTACH ... KEY ''` followed by `sqlcipher_export` writes a
//! plaintext copy of every record beside the profile. Every store connection
//! therefore sets `SQLITE_LIMIT_ATTACHED` to 0 before any SQL; no pragma lifts a
//! limit, so no SQL text can undo it.
//!
//! Each test runs real `SQLCipher` in a temporary directory (on a database file
//! keyed by a real key of the password chain, where the test has one) and
//! asserts both the engine's refusal
//! (code and exact message, which names the limit 0) and that the directory
//! still holds no file but the profile database. Unit tests, because the
//! connection and the two openers are private to this module.

use std::collections::BTreeSet;
use std::path::Path;

use rusqlite::limits::Limit;
use rusqlite::{Connection, OpenFlags, ffi};

use super::Database;
use super::sqlcipher::{open_connection, open_memory_connection};
use crate::test_fixture::real_keys;

/// The file name of the profile database in each test directory.
const DATABASE_FILE: &str = "profile.db";

/// The message `SQLite` gives for any attach beyond the limit, here the limit 0.
const ATTACH_REFUSED: &str = "too many attached databases - max 0";

/// A database created at `directory`/`DATABASE_FILE` with a real key, as every
/// profile is.
fn created_database(directory: &Path, password_text: &str) -> Database {
    let (_, database_key, _) = real_keys(password_text);
    Database::create(&directory.join(DATABASE_FILE), &database_key).expect("create database")
}

/// The names of the entries of `directory`, sorted.
fn entries(directory: &Path) -> BTreeSet<String> {
    std::fs::read_dir(directory)
        .expect("read the test directory")
        .map(|entry| {
            entry
                .expect("a directory entry")
                .file_name()
                .into_string()
                .expect("a UTF-8 name")
        })
        .collect()
}

/// `directory` holds the profile database and nothing else: no target file,
/// no `-journal` of it.
fn assert_only_the_database(directory: &Path) {
    assert_eq!(
        entries(directory),
        BTreeSet::from([DATABASE_FILE.to_owned()]),
        "a refused statement left a file beside the database"
    );
}

/// `result` is the engine's refusal of an attach at the limit 0, and not any
/// other error (a wrong key, a syntax error or a missing feature does not count).
fn assert_attach_refused<T: std::fmt::Debug>(result: rusqlite::Result<T>) {
    match result {
        Err(rusqlite::Error::SqliteFailure(failure, Some(message))) => {
            assert_eq!(failure.extended_code, ffi::SQLITE_ERROR, "{message}");
            assert_eq!(message, ATTACH_REFUSED);
        }
        other => panic!("expected the attach limit to refuse the statement, got {other:?}"),
    }
}

/// The first statement of the plaintext export route (`sqlcipher_export` into
/// the attached schema follows it): attach a new file without a key.
fn attach_plaintext(connection: &Connection, target: &Path) -> rusqlite::Result<usize> {
    let target = target.to_str().expect("a UTF-8 path");
    connection.execute("ATTACH DATABASE ?1 AS plaintext KEY ''", [target])
}

#[test]
fn an_attach_on_a_created_database_is_refused_and_creates_no_file() {
    let directory = tempfile::tempdir().expect("tempdir");
    let database = created_database(directory.path(), "attach on create test password");
    let target = directory.path().join("plaintext.db");

    assert_attach_refused(attach_plaintext(database.connection(), &target));
    assert!(!target.try_exists().expect("stat the target"));
    assert_only_the_database(directory.path());
}

#[test]
fn an_attach_on_an_opened_database_is_refused_and_creates_no_file() {
    let directory = tempfile::tempdir().expect("tempdir");
    let (_, database_key, _) = real_keys("attach on open test password");
    let path = directory.path().join(DATABASE_FILE);
    drop(Database::create(&path, &database_key).expect("create database"));
    let database = Database::open(&path, &database_key).expect("open database");
    // A live connection: it has written and read a record before the attach.
    database.put("record", b"value").expect("put");
    let target = directory.path().join("plaintext.db");

    assert_attach_refused(attach_plaintext(database.connection(), &target));
    assert!(!target.try_exists().expect("stat the target"));
    assert_only_the_database(directory.path());
}

#[test]
fn a_vacuum_into_a_file_is_refused_and_creates_no_file() {
    let directory = tempfile::tempdir().expect("tempdir");
    let database = created_database(directory.path(), "vacuum into test password");
    database.put("record", b"value").expect("put");
    let target = directory.path().join("copy.db");
    let target_text = target.to_str().expect("a UTF-8 path");

    assert_attach_refused(
        database
            .connection()
            .execute("VACUUM INTO ?1", [target_text]),
    );
    assert!(!target.try_exists().expect("stat the target"));
    assert_only_the_database(directory.path());
}

#[test]
fn a_plain_vacuum_is_refused() {
    let directory = tempfile::tempdir().expect("tempdir");
    let database = created_database(directory.path(), "plain vacuum test password");
    database.put("record", b"value").expect("put");

    assert_attach_refused(database.connection().execute_batch("VACUUM"));
    assert_only_the_database(directory.path());
}

/// The order half of the rule: the limit is already 0 on the connection the
/// opener hands out, before the caller runs any statement (no key, no pragma,
/// no schema yet), so no SQL of the connect path runs without it.
#[test]
fn the_opener_hands_out_a_connection_that_refuses_an_attach_before_any_statement() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join(DATABASE_FILE);
    // An empty file is an empty database for SQLite; it needs no key to parse
    // an ATTACH.
    drop(pigeon_platform::key_files::create_new_private(&path).expect("create the empty file"));
    let connection =
        open_connection(&path, OpenFlags::SQLITE_OPEN_READ_WRITE).expect("open the empty file");

    assert_eq!(
        connection
            .limit(Limit::SQLITE_LIMIT_ATTACHED)
            .expect("read the limit"),
        0
    );
    let target = directory.path().join("plaintext.db");
    assert_attach_refused(attach_plaintext(&connection, &target));
    assert!(!target.try_exists().expect("stat the target"));
    assert_only_the_database(directory.path());
}

/// The in-memory half: a connection without a file (the process-wide
/// memory-security switch runs on one) can still attach a file, so the one
/// in-memory opener hands it out with the same limit, before any statement.
#[test]
fn the_in_memory_opener_hands_out_a_connection_that_refuses_an_attach_before_any_statement() {
    let directory = tempfile::tempdir().expect("tempdir");
    let connection = open_memory_connection().expect("open in memory");

    assert_eq!(
        connection
            .limit(Limit::SQLITE_LIMIT_ATTACHED)
            .expect("read the limit"),
        0
    );
    let target = directory.path().join("plaintext.db");
    assert_attach_refused(attach_plaintext(&connection, &target));
    assert!(!target.try_exists().expect("stat the target"));
    assert!(
        entries(directory.path()).is_empty(),
        "a refused attach left a file"
    );
}
