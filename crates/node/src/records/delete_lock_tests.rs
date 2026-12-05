// SPDX-License-Identifier: AGPL-3.0-only
//! The lock on the records connections: once a file is open, neither
//! the writer nor the reader runs a statement that would switch the delete
//! guards off, and SQLite's defensive mode is on.

use rusqlite::config::DbConfig;
use rusqlite::{Connection, ErrorCode};

use super::connection_lock::{
    COUNTER_TABLE, COUNTER_TRIGGERS, HANDLE_BYTES_TABLE, HANDLE_BYTES_TRIGGERS,
};
use super::database::RecordDatabase;
use super::delete_guard::{self, DELETE_FLAG_TABLE, GUARD_ABORT_MESSAGE};

fn database() -> (tempfile::TempDir, RecordDatabase) {
    let directory = tempfile::tempdir().unwrap();
    let database = RecordDatabase::open(&directory.path().join("records.db")).unwrap();
    (directory, database)
}

fn is_refused(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::SqliteFailure(failure, _)
            if failure.code == ErrorCode::AuthorizationForStatementDenied
    )
}

/// The names of the triggers of the file, sorted.
fn schema_triggers(connection: &Connection) -> Vec<String> {
    let mut statement = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' ORDER BY name")
        .unwrap();
    statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// `statement` is refused on the writer and on the reader, and nothing it named
/// has changed: every trigger is still there and recursive triggers are on.
fn assert_refused_on_both_connections(statement: &str) {
    let (_directory, database) = database();
    let guards_before = schema_triggers(&database.writer());
    for connection in [&database.writer(), &database.reader()] {
        let error = connection.execute_batch(statement).unwrap_err();
        assert!(is_refused(&error), "{statement}: {error}");
    }
    let writer = database.writer();
    assert_eq!(schema_triggers(&writer), guards_before, "{statement}");
    let enabled: i64 = writer
        .query_row("PRAGMA recursive_triggers", [], |row| row.get(0))
        .unwrap();
    assert_eq!(enabled, 1, "{statement}");
}

#[test]
fn switching_recursive_triggers_off_is_refused() {
    assert_refused_on_both_connections("PRAGMA recursive_triggers = OFF;");
}

#[test]
fn dropping_a_guard_trigger_is_refused() {
    assert_refused_on_both_connections("DROP TRIGGER profiles_deletes_need_a_helper;");
}

#[test]
fn dropping_a_table_is_refused() {
    assert_refused_on_both_connections("DROP TABLE record_delete_flag;");
}

#[test]
fn altering_a_table_is_refused() {
    assert_refused_on_both_connections("ALTER TABLE profiles RENAME TO profiles_old;");
}

#[test]
fn creating_a_table_is_refused() {
    assert_refused_on_both_connections("CREATE TABLE extra (id INTEGER);");
}

#[test]
fn creating_a_temporary_trigger_is_refused() {
    assert_refused_on_both_connections(
        "CREATE TEMP TRIGGER cover BEFORE DELETE ON profiles BEGIN SELECT 1; END;",
    );
}

#[test]
fn writing_the_schema_is_refused() {
    assert_refused_on_both_connections("PRAGMA writable_schema = ON;");
}

#[test]
fn attaching_another_database_is_refused() {
    assert_refused_on_both_connections("ATTACH DATABASE ':memory:' AS other;");
}

#[test]
fn switching_the_reader_out_of_query_only_is_refused() {
    assert_refused_on_both_connections("PRAGMA query_only = OFF;");
}

#[test]
fn a_pragma_in_function_form_that_sets_a_value_is_refused() {
    assert_refused_on_both_connections("PRAGMA recursive_triggers(0);");
}

#[test]
fn reading_a_pragma_without_a_value_is_allowed() {
    let (_directory, database) = database();

    let reader: i64 = database
        .reader()
        .query_row("PRAGMA recursive_triggers", [], |row| row.get(0))
        .unwrap();

    assert_eq!(reader, 1);
}

#[test]
fn both_connections_run_in_defensive_mode() {
    let (_directory, database) = database();

    assert!(
        database
            .writer()
            .db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE)
            .unwrap()
    );
    assert!(
        database
            .reader()
            .db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE)
            .unwrap()
    );
}

#[test]
fn a_plain_connection_to_the_file_is_not_locked_and_the_guard_still_holds_for_a_delete() {
    // The lock is a property of the connections the node opens; the guard
    // triggers live in the file, so even a connection without the lock cannot
    // delete without the flag.
    let (directory, _database) = database();
    let plain = Connection::open(directory.path().join("records.db")).unwrap();
    plain
        .execute(
            "INSERT INTO admitted_identities (account_id) VALUES (zeroblob(32))",
            [],
        )
        .unwrap();

    let error = plain
        .execute("DELETE FROM admitted_identities", [])
        .unwrap_err();

    assert!(error.to_string().contains(GUARD_ABORT_MESSAGE), "{error}");
}

fn counter(connection: &Connection) -> i64 {
    connection
        .query_row(
            &format!("SELECT admitted FROM {COUNTER_TABLE} WHERE singleton = 1"),
            [],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn the_count_triggers_named_by_the_lock_exist_in_the_file() {
    let (_directory, database) = database();

    let triggers = schema_triggers(&database.writer());

    for trigger in COUNTER_TRIGGERS {
        assert!(triggers.iter().any(|name| name == trigger), "{trigger}");
    }
}

#[test]
fn an_admitted_row_still_moves_the_counter_through_the_count_trigger() {
    let (_directory, database) = database();
    let writer = database.writer();

    writer
        .execute(
            "INSERT INTO admitted_identities (account_id) VALUES (zeroblob(32))",
            [],
        )
        .unwrap();

    assert_eq!(counter(&writer), 1);
}

#[test]
fn updating_the_quota_counter_is_refused() {
    assert_refused_on_both_connections(&format!("UPDATE {COUNTER_TABLE} SET admitted = 0;"));
}

#[test]
fn replacing_the_quota_counter_is_refused() {
    assert_refused_on_both_connections(&format!(
        "INSERT OR REPLACE INTO {COUNTER_TABLE} (singleton, admitted) VALUES (1, 0);"
    ));
}

#[test]
fn deleting_the_quota_counter_is_refused() {
    assert_refused_on_both_connections(&format!("DELETE FROM {COUNTER_TABLE};"));
}

#[test]
fn a_refused_counter_reset_leaves_the_count_of_admitted_rows() {
    let (_directory, database) = database();
    let writer = database.writer();
    writer
        .execute(
            "INSERT INTO admitted_identities (account_id) VALUES (zeroblob(32))",
            [],
        )
        .unwrap();

    let error = writer
        .execute(&format!("UPDATE {COUNTER_TABLE} SET admitted = 0"), [])
        .unwrap_err();

    assert!(is_refused(&error), "{error}");
    assert_eq!(counter(&writer), 1);
}

#[test]
fn the_byte_count_triggers_named_by_the_lock_exist_in_the_file() {
    let (_directory, database) = database();

    let triggers = schema_triggers(&database.writer());

    for trigger in HANDLE_BYTES_TRIGGERS {
        assert!(triggers.iter().any(|name| name == trigger), "{trigger}");
    }
}

#[test]
fn a_handle_row_still_moves_the_byte_counter_through_the_count_triggers() {
    let (_directory, database) = database();
    let writer = database.writer();
    let bytes = |connection: &Connection| -> i64 {
        connection
            .query_row(
                &format!("SELECT bytes FROM {HANDLE_BYTES_TABLE} WHERE network_id = x'6e'"),
                [],
                |row| row.get(0),
            )
            .unwrap()
    };

    writer
        .execute(
            "INSERT INTO handle_records
                (network_id, index_kind, index_key, account_id, published_at, record)
             VALUES (x'6e', 1, zeroblob(32), zeroblob(32), 5, zeroblob(10))",
            [],
        )
        .unwrap();
    assert_eq!(bytes(&writer), 10);
}

#[test]
fn writing_the_byte_counter_of_the_handle_records_is_refused() {
    for statement in [
        format!("UPDATE {HANDLE_BYTES_TABLE} SET bytes = 0;"),
        format!(
            "INSERT OR REPLACE INTO {HANDLE_BYTES_TABLE} (network_id, bytes) VALUES (x'6e', 0);"
        ),
        format!("DELETE FROM {HANDLE_BYTES_TABLE};"),
    ] {
        assert_refused_on_both_connections(&statement);
    }
}

#[test]
fn writing_the_flag_table_outside_the_helper_is_refused() {
    assert_refused_on_both_connections(&format!(
        "INSERT INTO {DELETE_FLAG_TABLE} (singleton) VALUES (1);"
    ));
    assert_refused_on_both_connections(&format!("DELETE FROM {DELETE_FLAG_TABLE};"));
    assert_refused_on_both_connections(&format!("UPDATE {DELETE_FLAG_TABLE} SET singleton = 1;"));
}

#[test]
fn the_body_of_a_helper_cannot_write_the_flag_table() {
    let (_directory, database) = database();
    let mut writer = database.writer();
    let transaction = writer.transaction().unwrap();

    let result = delete_guard::with_deletes(&transaction, || {
        let cleared = transaction.execute(&format!("DELETE FROM {DELETE_FLAG_TABLE}"), []);
        assert!(is_refused(&cleared.unwrap_err()));
        Ok(())
    });

    result.unwrap();
}

#[test]
fn writing_a_sqlite_table_is_refused() {
    assert_refused_on_both_connections("DELETE FROM sqlite_sequence;");
    assert_refused_on_both_connections("UPDATE sqlite_sequence SET seq = 0;");
    assert_refused_on_both_connections("INSERT INTO sqlite_sequence (name, seq) VALUES ('x', 0);");
}

#[test]
fn a_key_taken_after_a_refused_sequence_reset_still_gets_a_new_position() {
    let (_directory, database) = database();
    let writer = database.writer();
    let insert = "INSERT INTO one_time_prekeys (account_id, device_id, prekey_id, public_key)
                  VALUES (zeroblob(32), 1, ?1, zeroblob(33))";
    writer
        .execute(
            "INSERT INTO identity_docs (account_id, record, format) VALUES (zeroblob(32), x'00', 1)",
            [],
        )
        .unwrap();
    writer.execute(insert, [1]).unwrap();
    let error = writer
        .execute("UPDATE sqlite_sequence SET seq = 0", [])
        .unwrap_err();
    assert!(is_refused(&error), "{error}");

    writer.execute(insert, [2]).unwrap();

    let positions: Vec<i64> = writer
        .prepare("SELECT position FROM one_time_prekeys ORDER BY position")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(positions, [1, 2]);
}

#[test]
fn a_window_open_for_one_connection_does_not_let_another_connection_write_the_flag() {
    let (_first_directory, first) = database();
    let (_second_directory, second) = database();
    let mut first_writer = first.writer();
    let transaction = first_writer.transaction().unwrap();

    // While the window of the first connection is open, a write on the second
    // one, on the same thread, is refused.
    let _window = super::connection_lock::FlagWriteWindow::open(&transaction).unwrap();
    let flag_insert = format!("INSERT INTO {DELETE_FLAG_TABLE} (singleton) VALUES (1)");
    let error = second.writer().execute(&flag_insert, []).unwrap_err();
    assert!(is_refused(&error), "{error}");
    let error = second.reader().execute(&flag_insert, []).unwrap_err();
    assert!(is_refused(&error), "{error}");
    let error = first.reader().execute(&flag_insert, []).unwrap_err();
    assert!(is_refused(&error), "{error}");
    // The connection the window belongs to may write the flag.
    transaction.execute(&flag_insert, []).unwrap();
}

#[test]
fn the_token_of_the_writer_cannot_be_changed_or_dropped() {
    let (_directory, database) = database();
    let writer = database.writer();

    for statement in [
        "UPDATE temp.record_connection_token SET token = 0",
        "DELETE FROM temp.record_connection_token",
        "DROP TABLE temp.record_connection_token",
    ] {
        let error = writer.execute(statement, []).unwrap_err();
        assert!(is_refused(&error), "{statement}: {error}");
    }
}
