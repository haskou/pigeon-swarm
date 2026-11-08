// SPDX-License-Identifier: AGPL-3.0-only
//! The steps from schema 0 and schema 2 to schema 3 (ADR 0021 sections 2.5 and
//! 2.12), on real database files.

use std::{
    io,
    path::Path,
    sync::{Arc, Mutex},
};

use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_proto::mailbox::MailboxId;
use rusqlite::params;
use tracing_subscriber::fmt::MakeWriter;

use super::*;
use crate::{
    registry::{
        MailboxRegistry as _,
        tests::{Owner, open},
    },
    store::{
        MailboxStore as _, PutOutcome, SqliteMailboxStore, StoreLimits,
        tests::{LIMITS, id, put},
    },
};

/// The `blobs` table as schemas 0 and 2 had it: no digest and no write proof.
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
fn opening_a_v0_database_drops_its_registrations_and_every_blob_it_stored_without_a_proof() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    let (first, second, unregistered) = (id(1), id(2), id(3));
    write_v0_database(
        &path,
        &[first, second],
        &[(first, 30), (first, 30), (second, 20), (unregistered, 50)],
    );

    let store = SqliteMailboxStore::open(&path, LIMITS).unwrap();

    assert_eq!(store.mailbox_count().unwrap(), 0);
    assert_eq!(store.blob_count(&first).unwrap(), 0);
    assert_eq!(store.blob_count(&second).unwrap(), 0);
    // A blob of a mailbox nobody registered was stored without a write proof
    // as well: it cannot be verified, so it goes too.
    assert_eq!(store.blob_count(&unregistered).unwrap(), 0);
    assert_eq!(schema_number(&path), SCHEMA_VERSION);
    let names = tables(&path);
    assert!(
        !names.iter().any(|name| name == "mailbox_keys"),
        "{names:?}"
    );
    for table in ["mailbox_registrations", "mailbox_tombstones", "blobs"] {
        assert!(
            names.iter().any(|name| name == table),
            "{table} in {names:?}"
        );
    }
}

#[test]
fn the_quota_counts_no_blob_that_was_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    write_v0_database(&path, &[id(1)], &[(id(1), 80), (id(3), 50)]);

    let store = SqliteMailboxStore::open(&path, LIMITS).unwrap();

    // 100 bytes allowed and every old blob is gone: 101 do not fit, 100 do.
    assert_eq!(put(&store, &id(4), &[0; 101]), PutOutcome::QuotaExceeded);
    assert_eq!(put(&store, &id(4), &[0; 100]), PutOutcome::Stored);
}

#[test]
fn the_drop_is_logged_once_at_warn_with_counts_and_no_mailbox_id() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    let (first, second) = (id(0xAB), id(0xCD));
    write_v0_database(
        &path,
        &[first, second],
        &[(first, 10), (second, 10), (second, 10)],
    );

    let (store, text) = logged(|| SqliteMailboxStore::open(&path, LIMITS).unwrap());

    let warnings: Vec<&str> = text.lines().filter(|line| line.contains("WARN")).collect();
    assert_eq!(warnings.len(), 1, "{text}");
    assert!(warnings[0].contains("registrations=2"), "{text}");
    assert!(warnings[0].contains("blobs=3"), "{text}");
    assert!(
        warnings[0].contains("dropped the v0 mailbox registry"),
        "{text}"
    );
    assert!(!warnings[0].contains("are kept"), "{text}");
    assert_eq!(text.lines().count(), 1, "nothing else is logged: {text}");
    for secret in ["abababab", "cdcdcdcd", "171, 171", "205, 205"] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
    drop(store);

    // The second start sees schema 3 and says nothing.
    let (reopened, text) = logged(|| SqliteMailboxStore::open(&path, LIMITS).unwrap());
    assert_eq!(text, "", "a migrated database logs nothing");
    assert_eq!(reopened.mailbox_count().unwrap(), 0);
}

#[test]
fn a_new_database_has_schema_3_and_logs_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");

    let (_store, text) = logged(|| SqliteMailboxStore::open(&path, LIMITS).unwrap());

    assert_eq!(text, "");
    assert_eq!(schema_number(&path), SCHEMA_VERSION);
}

#[test]
fn a_v0_database_without_registrations_still_loses_its_unproven_blobs() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    write_v0_database(&path, &[], &[(id(7), 12)]);

    let (store, text) = logged(|| SqliteMailboxStore::open(&path, LIMITS).unwrap());

    assert_eq!(store.blob_count(&id(7)).unwrap(), 0);
    assert_eq!(schema_number(&path), SCHEMA_VERSION);
    assert!(text.contains("registrations=0"), "{text}");
    assert!(text.contains("blobs=1"), "{text}");
}

/// A schema 2 database as PS-498 and PS-527 left it: a registration, blobs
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
fn opening_a_schema_2_database_drops_its_unproven_blobs_and_keeps_its_registrations() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    let owner = Owner::new();
    write_schema_2_database(
        &path,
        &owner,
        &[(owner.id(), 20), (owner.id(), 20), (id(9), 5)],
    );

    let (store, text) = logged(|| SqliteMailboxStore::open(&path, LIMITS).unwrap());

    assert_eq!(store.blob_count(&owner.id()).unwrap(), 0);
    assert_eq!(store.blob_count(&id(9)).unwrap(), 0);
    assert!(store.registration(&owner.id()).unwrap().is_some());
    assert_eq!(schema_number(&path), SCHEMA_VERSION);
    assert_eq!(
        text.lines().filter(|line| line.contains("WARN")).count(),
        1,
        "{text}"
    );
    // The line for schema 2 says blobs were dropped and registrations kept; it
    // never speaks of a registry or a registration count.
    let line = text.lines().find(|line| line.contains("WARN")).unwrap();
    // Without the log prefix, whose module path names the registry.
    let warning = line.split_once("registry_schema: ").unwrap().1;
    assert!(warning.contains("blobs=3"), "{text}");
    assert!(
        warning.contains("registrations and tombstones are kept"),
        "{text}"
    );
    assert!(!warning.contains("registrations="), "{text}");
    assert!(!warning.contains("registry"), "{text}");
    // The new layout works: a proven blob is stored and survives the next start.
    assert_eq!(put(&store, &owner.id(), b"proven"), PutOutcome::Stored);
    drop(store);
    let (reopened, text) = logged(|| SqliteMailboxStore::open(&path, LIMITS).unwrap());
    assert_eq!(text, "");
    assert_eq!(reopened.blob_count(&owner.id()).unwrap(), 1);
}

#[test]
fn registrations_made_after_the_step_survive_the_next_start() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    write_v0_database(&path, &[id(1)], &[]);
    let owner = Owner::new();
    let record = owner.record(1);
    {
        let store = SqliteMailboxStore::open(&path, LIMITS).unwrap();
        store.register(&record, open(10)).unwrap();
    }
    let store = SqliteMailboxStore::open(&path, LIMITS).unwrap();
    assert_eq!(store.registration(&owner.id()).unwrap(), Some(record));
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
fn a_database_of_a_schema_this_node_does_not_know_is_refused_and_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    write_v0_database(&path, &[id(1)], &[(id(1), 10)]);
    Connection::open(&path)
        .unwrap()
        .execute_batch("PRAGMA user_version = 4;")
        .unwrap();

    let error = SqliteMailboxStore::open(
        &path,
        StoreLimits {
            max_total_bytes: 100,
            max_blobs_per_mailbox: 3,
            mailbox_slots: None,
        },
    )
    .unwrap_err();

    assert!(error.to_string().contains("unsupported"), "{error}");
    // Nothing was dropped or created.
    assert_eq!(schema_number(&path), 4);
    assert!(tables(&path).iter().any(|name| name == "mailbox_keys"));
    let blobs: i64 = Connection::open(&path)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get(0))
        .unwrap();
    assert_eq!(blobs, 1);
}

#[test]
fn a_foreign_database_is_refused_without_a_single_write() {
    for number in [1, 4, 99, -1] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mailboxes.db");
        write_foreign_database(&path, number);
        let (tables_before, bytes_before) = (tables(&path), std::fs::read(&path).unwrap());
        assert_eq!(journal_mode(&path), "delete");

        let error = SqliteMailboxStore::open(&path, LIMITS).unwrap_err();

        assert!(error.to_string().contains("unsupported"), "{error}");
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
