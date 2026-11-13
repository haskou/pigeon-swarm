// SPDX-License-Identifier: AGPL-3.0-only
//! The mechanisms that guard deletion (PS-767): `recursive_triggers` is on for
//! every connection of every open path, every table of the file has its
//! guards, a file from an older build gets them on the next open, and the helper
//! flag only exists inside a helper's transaction.

use std::path::Path;

use rusqlite::{Connection, ErrorCode};

use super::database::RecordDatabase;
use super::delete_guard::{
    self, DELETE_FLAG_TABLE, GUARD_ABORT_MESSAGE, guard_changes, protected_tables,
};

fn open(path: &Path) -> RecordDatabase {
    RecordDatabase::open(path).unwrap()
}

fn recursive_triggers(connection: &Connection) -> i64 {
    connection
        .query_row("PRAGMA recursive_triggers", [], |row| row.get(0))
        .unwrap()
}

fn count(connection: &Connection, sql: &str) -> i64 {
    connection.query_row(sql, [], |row| row.get(0)).unwrap()
}

fn trigger_sql(connection: &Connection, name: &str) -> Option<String> {
    connection
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = ?1",
            [name],
            |row| row.get(0),
        )
        .ok()
}

/// `major.minor.patch` of a `SQLite` version text, as numbers: a text compare
/// would put `3.9.0` above `3.54.0`.
fn parse_version(text: &str) -> (u64, u64, u64) {
    let mut parts = text.split('.').map(|part| part.parse::<u64>().unwrap());
    let mut next = || parts.next().unwrap();
    (next(), next(), next())
}

#[test]
fn a_version_is_compared_by_number_and_not_by_text() {
    assert!(parse_version("3.9.0") < parse_version("3.54.0"));
    assert!(parse_version("3.53.4") < parse_version("3.54.0"));
    assert!(parse_version("3.54.1") >= parse_version("3.54.0"));
    assert!(parse_version("3.100.0") > parse_version("3.54.0"));
}

/// RUSTSEC-2026-0459 (PS-1196): `SQLite` before 3.54.0 returns uninitialised
/// page-cache memory for a database opened beside a `-wal` file of another
/// page size, and the records database of a node is a WAL database whose rows
/// are served to peers. The writer, as `open` leaves it (locked), is in WAL
/// mode with `synchronous = FULL` (2), and the library it runs on is 3.54.0 or
/// later: read from the connection, so it is the linked library and not a
/// header constant, the lockfile or the crate metadata. Run with `-p
/// pigeon-node` alone it is the plain bundled `SQLite`; run with the
/// workspace it is the `SQLCipher` build the store links.
#[test]
fn the_writer_is_a_wal_connection_on_sqlite_3_54_0_or_later() {
    let directory = tempfile::tempdir().unwrap();
    let database = open(&directory.path().join("records.db"));
    let writer = database.writer();

    let journal_mode: String = writer
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    let synchronous = count(&writer, "PRAGMA synchronous");
    let version: String = writer
        .query_row("SELECT sqlite_version()", [], |row| row.get(0))
        .unwrap();

    assert_eq!(journal_mode, "wal");
    assert_eq!(synchronous, 2, "FULL");
    assert!(
        parse_version(&version) >= (3, 54, 0),
        "the linked SQLite is {version}, RUSTSEC-2026-0459 is fixed in 3.54.0"
    );
}

#[test]
fn a_fresh_database_has_recursive_triggers_on_for_its_writer_and_reader() {
    let directory = tempfile::tempdir().unwrap();
    let database = open(&directory.path().join("records.db"));

    assert_eq!(recursive_triggers(&database.writer()), 1);
    assert_eq!(recursive_triggers(&database.reader()), 1);
}

#[test]
fn a_reopened_database_has_recursive_triggers_on_for_its_writer_and_reader() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("records.db");
    drop(open(&path));

    let database = open(&path);

    assert_eq!(recursive_triggers(&database.writer()), 1);
    assert_eq!(recursive_triggers(&database.reader()), 1);
}

#[test]
fn every_table_has_a_delete_guard_and_a_key_guard_with_the_helper_message() {
    let directory = tempfile::tempdir().unwrap();
    let database = open(&directory.path().join("records.db"));
    let writer = database.writer();

    let tables = protected_tables(&writer).unwrap();
    assert!(tables.len() >= 9, "{tables:?}");
    for table in tables {
        for (kind, event) in [
            ("deletes", "BEFORE DELETE ON"),
            ("key_changes", "BEFORE UPDATE OF"),
        ] {
            let sql = trigger_sql(&writer, &format!("{table}_{kind}_need_a_helper"))
                .unwrap_or_else(|| panic!("{table}: no {kind} guard"));
            assert!(sql.contains(event), "{table}: {sql}");
            assert!(sql.contains(GUARD_ABORT_MESSAGE), "{table}: {sql}");
        }
    }
}

#[test]
fn the_flag_table_is_not_a_protected_table() {
    let directory = tempfile::tempdir().unwrap();
    let database = open(&directory.path().join("records.db"));

    let tables = protected_tables(&database.writer()).unwrap();

    assert!(!tables.iter().any(|table| table == DELETE_FLAG_TABLE));
}

#[test]
fn the_flag_table_starts_empty() {
    let directory = tempfile::tempdir().unwrap();
    let database = open(&directory.path().join("records.db"));

    let flags = count(
        &database.writer(),
        &format!("SELECT count(*) FROM {DELETE_FLAG_TABLE}"),
    );

    assert_eq!(flags, 0);
}

#[test]
fn a_stale_committed_flag_is_cleared_when_the_file_is_opened() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("records.db");
    drop(open(&path));
    Connection::open(&path)
        .unwrap()
        .execute(
            &format!("INSERT INTO {DELETE_FLAG_TABLE} (singleton) VALUES (1)"),
            [],
        )
        .unwrap();

    let database = open(&path);

    let flags = count(
        &database.writer(),
        &format!("SELECT count(*) FROM {DELETE_FLAG_TABLE}"),
    );
    assert_eq!(flags, 0);
}

#[test]
fn a_file_from_before_the_delete_guards_gets_them_on_the_next_open() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("records.db");
    let tables = protected_tables(&open(&path).writer()).unwrap();
    {
        let older = Connection::open(&path).unwrap();
        for table in &tables {
            for kind in ["deletes", "key_changes"] {
                older
                    .execute(
                        &format!("DROP TRIGGER IF EXISTS \"{table}_{kind}_need_a_helper\""),
                        [],
                    )
                    .unwrap();
            }
        }
        older
            .execute(&format!("DROP TABLE {DELETE_FLAG_TABLE}"), [])
            .unwrap();
    }

    let database = open(&path);

    let guards = count(
        &database.writer(),
        "SELECT count(*) FROM sqlite_master
         WHERE type = 'trigger' AND name LIKE '%\\_need\\_a\\_helper' ESCAPE '\\'",
    );
    assert_eq!(guards, i64::try_from(2 * tables.len()).unwrap());
}

#[test]
fn a_table_added_to_the_file_gets_its_guards_on_the_next_open() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("records.db");
    drop(open(&path));
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TABLE later_records (id INTEGER PRIMARY KEY, note TEXT);
             INSERT INTO later_records VALUES (1, 'kept');",
        )
        .unwrap();

    let database = open(&path);

    let writer = database.writer();
    assert!(
        protected_tables(&writer)
            .unwrap()
            .contains(&"later_records".to_owned())
    );
    let error = writer
        .execute(
            "INSERT OR REPLACE INTO later_records VALUES (1, 'replaced')",
            [],
        )
        .unwrap_err();
    assert!(
        matches!(&error, rusqlite::Error::SqliteFailure(failure, Some(message))
            if failure.code == ErrorCode::ConstraintViolation && message == GUARD_ABORT_MESSAGE),
        "{error}"
    );
    let error = writer
        .execute("UPDATE later_records SET id = 2", [])
        .unwrap_err();
    assert!(error.to_string().contains(GUARD_ABORT_MESSAGE), "{error}");
    let note: String = writer
        .query_row("SELECT note FROM later_records WHERE id = 1", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(note, "kept");
}

#[test]
fn an_old_guard_body_is_replaced_on_the_next_open() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("records.db");
    drop(open(&path));
    {
        let older = Connection::open(&path).unwrap();
        older
            .execute_batch(
                "DROP TRIGGER profiles_deletes_need_a_helper;
                 CREATE TRIGGER profiles_deletes_need_a_helper BEFORE DELETE ON profiles
                 BEGIN SELECT 1; END;",
            )
            .unwrap();
    }

    let database = open(&path);

    let sql = trigger_sql(&database.writer(), "profiles_deletes_need_a_helper").unwrap();
    assert!(sql.contains(GUARD_ABORT_MESSAGE), "{sql}");
}

#[test]
fn a_column_level_on_conflict_replace_is_refused_by_the_delete_guard() {
    let connection = Connection::open_in_memory().unwrap();
    connection
        .execute_batch("PRAGMA recursive_triggers = ON;")
        .unwrap();
    connection
        .execute_batch(
            "CREATE TABLE planted (id INTEGER PRIMARY KEY, label BLOB UNIQUE ON CONFLICT REPLACE);
             INSERT INTO planted VALUES (1, x'aa');",
        )
        .unwrap();
    delete_guard::create_flag_table(&connection).unwrap();
    guard_changes(&connection, "planted").unwrap();

    let error = connection
        .execute("INSERT INTO planted VALUES (2, x'aa')", [])
        .unwrap_err();

    assert!(error.to_string().contains(GUARD_ABORT_MESSAGE), "{error}");
    let rows = count(&connection, "SELECT count(*) FROM planted WHERE id = 1");
    assert_eq!(rows, 1, "the conflicting row was not replaced");
}
