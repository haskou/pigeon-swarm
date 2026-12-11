// SPDX-License-Identifier: AGPL-3.0-only
//! The order half of the attach rule (spec section 3.15.7): the limit of
//! attached databases is already 0 on the connection each opener hands out,
//! before any statement (no key, no pragma, no schema yet), so no SQL text of
//! the connect path runs without it. Each test asserts the engine's refusal
//! (code and exact message, which names the limit 0) and that the directory
//! holds no new file.

use std::path::Path;

use rusqlite::ffi;
use rusqlite::limits::Limit;

use super::{ATTACHED_DATABASES, LimitedConnection};
use crate::BackendError;
use crate::test_fixture::{DATABASE_FILE, entries};

/// The message `SQLite` gives for any attach beyond the limit, here the limit 0.
const ATTACH_REFUSED: &str = "too many attached databases - max 0";

/// `result` is the engine's refusal of an attach at the limit 0, and not any
/// other error (a wrong key, a syntax error or a missing feature does not count).
pub(crate) fn assert_attach_refused<T: std::fmt::Debug>(result: rusqlite::Result<T>) {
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
pub(crate) fn attach_plaintext(
    connection: &rusqlite::Connection,
    target: &Path,
) -> rusqlite::Result<usize> {
    let target = target.to_str().expect("a UTF-8 path");
    connection.execute("ATTACH DATABASE ?1 AS plaintext KEY ''", [target])
}

#[test]
fn no_database_may_be_attached() {
    assert_eq!(ATTACHED_DATABASES, 0);
}

#[test]
fn the_opener_hands_out_a_connection_that_refuses_an_attach_before_any_statement() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join(DATABASE_FILE);
    // An empty file is an empty database for SQLite; it needs no key to parse
    // an ATTACH.
    pigeon_test_support::files::write(&path, []).expect("the empty file");
    let opened = LimitedConnection::open_read_write(&path)
        .ok()
        .expect("open the empty file");

    assert_eq!(
        opened
            .connection()
            .limit(Limit::SQLITE_LIMIT_ATTACHED)
            .expect("read the limit"),
        0
    );
    let target = directory.path().join("plaintext.db");
    assert_attach_refused(attach_plaintext(opened.connection(), &target));
    assert!(!target.try_exists().expect("stat the target"));
    assert_eq!(entries(directory.path()), [DATABASE_FILE.to_owned()].into());
}

/// The in-memory half: a connection without a file (the process-wide
/// memory-security switch runs on one) can still attach a file, so the one
/// in-memory opener hands it out with the same limit, before any statement.
#[test]
fn the_in_memory_opener_hands_out_a_connection_that_refuses_an_attach_before_any_statement() {
    let directory = tempfile::tempdir().expect("tempdir");
    let opened = LimitedConnection::open_in_memory()
        .ok()
        .expect("open in memory");

    assert_eq!(
        opened
            .connection()
            .limit(Limit::SQLITE_LIMIT_ATTACHED)
            .expect("read the limit"),
        0
    );
    let target = directory.path().join("plaintext.db");
    assert_attach_refused(attach_plaintext(opened.connection(), &target));
    assert!(!target.try_exists().expect("stat the target"));
    assert!(
        entries(directory.path()).is_empty(),
        "a refused attach left a file"
    );
}

/// The read-write opener never creates: a missing file is a fault with the
/// code `SQLite` gives a file it cannot open, and no file appears.
#[test]
fn the_read_write_opener_creates_no_missing_file() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join(DATABASE_FILE);

    let refused = LimitedConnection::open_read_write(&path)
        .err()
        .map(|failure| failure.0);

    assert_eq!(
        refused,
        Some(BackendError::Fault(Some(ffi::SQLITE_CANTOPEN)))
    );
    assert!(
        entries(directory.path()).is_empty(),
        "the opener created a file"
    );
}

/// The read-write opener hands out a connection that may write, so a new
/// profile gets its tables in the empty file.
#[test]
fn the_read_write_opener_opens_for_writing() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join(DATABASE_FILE);
    pigeon_test_support::files::write(&path, []).expect("the empty file");
    let opened = LimitedConnection::open_read_write(&path)
        .ok()
        .expect("open");

    opened
        .connection()
        .execute_batch("CREATE TABLE written (id INTEGER)")
        .expect("a write on the opened file");
    assert!(
        !opened
            .connection()
            .is_readonly(rusqlite::MAIN_DB)
            .expect("the read-only flag")
    );
}
