// SPDX-License-Identifier: AGPL-3.0-only
//! The schema number: one schema, created directly in a new file, and every
//! other database refused (ADR 0021 section 2.12), on real database files.

use std::{
    io,
    path::Path,
    sync::{Arc, Mutex},
};

use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_proto::mailbox_id::MailboxId;
use rusqlite::params;
use tracing_subscriber::fmt::MakeWriter;

use super::*;
use crate::{
    registry::{
        MailboxRegistry as _,
        tests::{Owner, open},
    },
    store::{
        MailboxStore as _, PutOutcome, SqliteMailboxStore,
        tests::{LIMITS, id, put},
    },
};

/// The `blobs` table as the older layouts had it: no digest and no write proof.
const BLOBS_WITHOUT_PROOFS: &str = "
CREATE TABLE blobs (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    mailbox_id BLOB NOT NULL,
    len        INTEGER NOT NULL,
    blob       BLOB NOT NULL
);
CREATE INDEX blobs_by_mailbox ON blobs (mailbox_id, seq);
CREATE TABLE write_probe (id INTEGER PRIMARY KEY CHECK (id = 1), beats INTEGER NOT NULL);
";

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Capture {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Everything `work` logs at any level, as text.
fn logged<T>(work: impl FnOnce() -> T) -> (T, String) {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let result = tracing::subscriber::with_default(subscriber, work);
    let text = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    (result, text)
}

/// A database as `/pigeon/mailbox/0` left it: the blob tables, `mailbox_keys`
/// with a real device authentication key per registered mailbox, schema 0.
fn write_v0_database(path: &Path, registered: &[MailboxId], blobs: &[(MailboxId, usize)]) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(BLOBS_WITHOUT_PROOFS).unwrap();
    conn.execute_batch(
        "CREATE TABLE mailbox_keys (
             mailbox_id BLOB PRIMARY KEY,
             public_key BLOB NOT NULL
         ) WITHOUT ROWID;",
    )
    .unwrap();
    for mailbox in registered {
        let key = DeviceAuthKey::generate_for_tests()
            .unwrap()
            .public_key()
            .unwrap();
        conn.execute(
            "INSERT INTO mailbox_keys (mailbox_id, public_key) VALUES (?1, ?2)",
            params![mailbox.as_bytes().as_slice(), key.serialize().as_slice()],
        )
        .unwrap();
    }
    for (mailbox, len) in blobs {
        conn.execute(
            "INSERT INTO blobs (mailbox_id, len, blob) VALUES (?1, ?2, ?3)",
            params![
                mailbox.as_bytes().as_slice(),
                i64::try_from(*len).unwrap(),
                vec![0_u8; *len]
            ],
        )
        .unwrap();
    }
}

fn schema_number(path: &Path) -> i64 {
    Connection::open(path)
        .unwrap()
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap()
}

fn tables(path: &Path) -> Vec<String> {
    let conn = Connection::open(path).unwrap();
    let mut statement = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap();
    statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[test]
fn a_new_database_has_schema_5_and_logs_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");

    let (_store, text) = logged(|| SqliteMailboxStore::open(&path, LIMITS).unwrap());

    assert_eq!(text, "");
    assert_eq!(schema_number(&path), SCHEMA_VERSION);
    let names = tables(&path);
    for table in [
        "mailbox_registrations",
        "mailbox_tombstones",
        "admission_tokens",
        "blobs",
        "mailbox_confirmed",
        "mailbox_confirm_floors",
    ] {
        assert!(
            names.iter().any(|name| name == table),
            "{table} in {names:?}"
        );
    }
}

#[test]
fn an_empty_file_of_schema_0_is_a_new_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    // The file exists and has a schema number of 0, but holds nothing.
    Connection::open(&path)
        .unwrap()
        .execute_batch("PRAGMA user_version = 0;")
        .unwrap();

    SqliteMailboxStore::open(&path, LIMITS).unwrap();

    assert_eq!(schema_number(&path), SCHEMA_VERSION);
}

#[test]
fn registrations_and_blobs_survive_the_next_start() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    let owner = Owner::new();
    let record = owner.record(1);
    {
        let store = SqliteMailboxStore::open(&path, LIMITS).unwrap();
        store.register(&record, open(10)).unwrap();
        assert_eq!(put(&store, &owner.id(), b"kept"), PutOutcome::Stored);
    }

    let (store, text) = logged(|| SqliteMailboxStore::open(&path, LIMITS).unwrap());

    assert_eq!(text, "", "a start on the current schema logs nothing");
    assert_eq!(store.registration(&owner.id()).unwrap(), Some(record));
    assert_eq!(store.blob_count(&owner.id()).unwrap(), 1);
}

/// A schema 2 database as an older node left it: a registration, blobs
/// without a write proof, `user_version = 2`.
fn write_schema_2_database(path: &Path, owner: &Owner, blobs: &[(MailboxId, usize)]) {
    {
        let store = SqliteMailboxStore::open(path, LIMITS).unwrap();
        store.register(&owner.record(1), open(10)).unwrap();
    }
    let conn = Connection::open(path).unwrap();
    conn.execute_batch("DROP TABLE blobs; DROP TABLE write_probe;")
        .unwrap();
    conn.execute_batch(BLOBS_WITHOUT_PROOFS).unwrap();
    for (mailbox, len) in blobs {
        conn.execute(
            "INSERT INTO blobs (mailbox_id, len, blob) VALUES (?1, ?2, ?3)",
            params![
                mailbox.as_bytes().as_slice(),
                i64::try_from(*len).unwrap(),
                vec![0_u8; *len]
            ],
        )
        .unwrap();
    }
    conn.execute_batch("PRAGMA user_version = 2;").unwrap();
}

#[test]
fn a_v0_database_is_refused_and_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    write_v0_database(&path, &[id(1)], &[(id(1), 10)]);

    let (error, text) = logged(|| SqliteMailboxStore::open(&path, LIMITS).unwrap_err());

    assert!(
        matches!(
            error,
            StoreError::UnsupportedSchema {
                found: 0,
                supported: SCHEMA_VERSION
            }
        ),
        "{error}"
    );
    assert_eq!(text, "", "nothing is dropped, so nothing is logged");
    // Nothing was dropped or created.
    assert_eq!(schema_number(&path), 0);
    assert!(tables(&path).iter().any(|name| name == "mailbox_keys"));
    assert!(
        !tables(&path)
            .iter()
            .any(|name| name == "mailbox_registrations")
    );
    let blobs: i64 = Connection::open(&path)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get(0))
        .unwrap();
    assert_eq!(blobs, 1);
}

#[test]
fn a_schema_2_database_is_refused_and_keeps_its_registrations_and_blobs() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    let owner = Owner::new();
    write_schema_2_database(&path, &owner, &[(owner.id(), 20), (id(9), 5)]);

    let error = SqliteMailboxStore::open(&path, LIMITS).unwrap_err();

    assert!(
        matches!(
            error,
            StoreError::UnsupportedSchema {
                found: 2,
                supported: SCHEMA_VERSION
            }
        ),
        "{error}"
    );
    assert_eq!(schema_number(&path), 2);
    let conn = Connection::open(&path).unwrap();
    for (table, rows) in [("mailbox_registrations", 1), ("blobs", 2)] {
        let count: i64 = conn
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, rows, "{table}");
    }
}

fn journal_mode(path: &Path) -> String {
    Connection::open(path)
        .unwrap()
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap()
}

/// A database file written by another version of the node: `number` as its
/// schema, one table of its own, rollback journal, and none of the tables or
/// the journal mode this node would set up.
fn write_foreign_database(path: &Path, number: i64) {
    Connection::open(path)
        .unwrap()
        .execute_batch(&format!(
            "CREATE TABLE foreign_rows (id INTEGER PRIMARY KEY);
             INSERT INTO foreign_rows (id) VALUES (7);
             PRAGMA user_version = {number};"
        ))
        .unwrap();
}

#[test]
fn a_foreign_database_is_refused_without_a_single_write() {
    for number in [0, 1, 2, 3, 4, 6, 99, -1] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mailboxes.db");
        write_foreign_database(&path, number);
        let (tables_before, bytes_before) = (tables(&path), std::fs::read(&path).unwrap());
        assert_eq!(journal_mode(&path), "delete");

        let error = SqliteMailboxStore::open(&path, LIMITS).unwrap_err();

        assert!(
            matches!(
                error,
                StoreError::UnsupportedSchema { found, supported: SCHEMA_VERSION } if found == number
            ),
            "schema {number}: {error}"
        );
        assert_eq!(tables(&path), tables_before, "schema {number}");
        assert_eq!(schema_number(&path), number);
        assert_eq!(journal_mode(&path), "delete", "schema {number}");
        // No blobs, write_probe or registry table, no WAL files, and the very
        // same bytes in the file.
        assert_eq!(std::fs::read(&path).unwrap(), bytes_before);
        let mut names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["mailboxes.db"], "schema {number}");
    }
}

/// The early refusal comes before the storage policy: a database in WAL mode
/// that this node refuses is not switched to the rollback journal first.
#[test]
fn a_foreign_database_in_wal_mode_is_refused_and_stays_in_wal_mode() {
    for number in [0, 3, 4] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mailboxes.db");
        write_foreign_database(&path, number);
        Connection::open(&path)
            .unwrap()
            .execute_batch("PRAGMA journal_mode = WAL;")
            .unwrap();
        // Every fixture connection is closed: the file is checkpointed.
        assert_eq!(journal_mode(&path), "wal");
        let (tables_before, bytes_before) = (tables(&path), std::fs::read(&path).unwrap());

        let error = SqliteMailboxStore::open(&path, LIMITS).unwrap_err();

        assert!(
            matches!(
                error,
                StoreError::UnsupportedSchema { found, supported: SCHEMA_VERSION } if found == number
            ),
            "schema {number}: {error}"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            bytes_before,
            "schema {number}"
        );
        assert_eq!(journal_mode(&path), "wal", "schema {number}");
        assert_eq!(tables(&path), tables_before, "schema {number}");
        assert_eq!(schema_number(&path), number);
    }
}

#[test]
fn a_file_of_schema_0_that_holds_only_a_view_is_not_a_new_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE VIEW foreign_view AS SELECT 1 AS one;")
        .unwrap();

    let error = SqliteMailboxStore::open(&path, LIMITS).unwrap_err();

    assert!(
        matches!(
            error,
            StoreError::UnsupportedSchema {
                found: 0,
                supported: SCHEMA_VERSION
            }
        ),
        "{error}"
    );
    assert_eq!(tables(&path), Vec::<String>::new());
}
