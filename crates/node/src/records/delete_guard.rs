// SPDX-License-Identifier: AGPL-3.0-only
//! What keeps a record row from being deleted or re-keyed outside the removal
//! and purge helpers (PS-767, decision D6 amended), enforced by the database
//! and not by reading the source.
//!
//! - **Guard triggers.** Every table of the file except the flag table gets a
//!   `BEFORE DELETE` trigger and a `BEFORE UPDATE OF <primary key>` trigger that
//!   abort unless the flag row is set. The tables are read from the schema when
//!   the file is opened, so a table added later is guarded without a list to
//!   update. A `REPLACE`, an `INSERT OR REPLACE`, an `UPDATE OR REPLACE` and a
//!   column-level `ON CONFLICT REPLACE` all delete through the delete trigger
//!   (the connection runs with `recursive_triggers` on, [`super::database`]);
//!   changing a primary key moves a row without a delete, which is why that has
//!   its own trigger.
//! - **The flag.** [`with_deletes`] inserts the flag row inside the caller's
//!   transaction, runs the body and deletes the row again whatever the body
//!   returns, so a committed transaction never holds it and a rolled back one
//!   loses it with the rows. The flag is a regular table: a SQLite trigger
//!   cannot read a `TEMP` table.
//! - **The lock.** [`super::connection_lock`] makes the connection refuse the
//!   statements that would switch the guards off at run time, and the writes to
//!   the flag table and the quota counter that the guards cannot see.

use rusqlite::Connection;

use super::{RecordStoreError, connection_lock};

/// The message of the abort that the guards raise: a row of a record table was
/// deleted or re-keyed outside a removal or purge helper.
pub(in crate::records) const GUARD_ABORT_MESSAGE: &str =
    "record rows are deleted or re-keyed only by a removal or purge helper";

/// The one-row table that marks the current transaction as a removal or purge
/// helper. Never guarded itself: the helper inserts and deletes its row.
pub(in crate::records) const DELETE_FLAG_TABLE: &str = "record_delete_flag";

/// Creates the flag table and clears a stale row of it: the file is opened
/// inside no helper, so a row found here was committed by a bug and would open
/// every guard for good.
pub(super) fn create_flag_table(connection: &Connection) -> Result<(), RecordStoreError> {
    connection.execute_batch(&format!(
        "CREATE TABLE IF NOT EXISTS {DELETE_FLAG_TABLE} (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1)
        );
        DELETE FROM {DELETE_FLAG_TABLE};"
    ))?;
    Ok(())
}

/// The tables the guards cover: every table of the main schema except the flag
/// table and SQLite's own, in the order they were created.
pub(in crate::records) fn protected_tables(
    connection: &Connection,
) -> Result<Vec<String>, RecordStoreError> {
    let mut statement = connection.prepare(
        "SELECT name FROM sqlite_master
         WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' AND name <> ?1
         ORDER BY rowid",
    )?;
    let names = statement
        .query_map([DELETE_FLAG_TABLE], |row| row.get(0))?
        .collect::<Result<Vec<String>, _>>()?;
    Ok(names)
}

/// Guards every protected table. Call it inside the schema transaction, after
/// every table and the flag table exist. Each guard is dropped and created
/// again, so a file made by an older build never keeps an old trigger body.
pub(super) fn install_guards(connection: &Connection) -> Result<(), RecordStoreError> {
    for table in protected_tables(connection)? {
        guard_changes(connection, &table)?;
    }
    Ok(())
}

/// Makes `table` refuse a delete and a change of its primary key unless the
/// current transaction is a removal or purge helper.
pub(in crate::records) fn guard_changes(
    connection: &Connection,
    table: &str,
) -> Result<(), RecordStoreError> {
    let quoted = quote(table);
    let delete_guard = quote(&format!("{table}_deletes_need_a_helper"));
    let key_guard = quote(&format!("{table}_key_changes_need_a_helper"));
    let condition = format!("WHEN NOT EXISTS (SELECT 1 FROM {DELETE_FLAG_TABLE})");
    let abort = format!("BEGIN SELECT RAISE(ABORT, '{GUARD_ABORT_MESSAGE}'); END;");
    connection.execute_batch(&format!(
        "DROP TRIGGER IF EXISTS {delete_guard};
         CREATE TRIGGER {delete_guard} BEFORE DELETE ON {quoted} {condition} {abort}
         DROP TRIGGER IF EXISTS {key_guard};"
    ))?;
    let key_columns = primary_key_columns(connection, table)?;
    if !key_columns.is_empty() {
        connection.execute_batch(&format!(
            "CREATE TRIGGER {key_guard} BEFORE UPDATE OF {} ON {quoted} {condition} {abort}",
            key_columns.join(", ")
        ))?;
    }
    Ok(())
}

/// The primary key columns of `table`, quoted, in key order.
fn primary_key_columns(
    connection: &Connection,
    table: &str,
) -> Result<Vec<String>, RecordStoreError> {
    let mut statement =
        connection.prepare("SELECT name FROM pragma_table_info(?1) WHERE pk > 0 ORDER BY pk")?;
    let columns = statement
        .query_map([table], |row| row.get::<_, String>(0))?
        .map(|name| name.map(|name| quote(&name)))
        .collect::<Result<Vec<String>, _>>()?;
    Ok(columns)
}

/// An identifier as SQL writes it: in double quotes, with a quote inside doubled.
fn quote(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

/// Runs `body` as a removal or purge helper: the guards let it delete.
///
/// The caller must be inside a transaction, which is the one that carries the
/// deletes: the flag row is inserted into it, so a rollback clears the flag
/// with the rows. The row is deleted again before this returns, on `Ok` and on
/// `Err`; a caller that propagates the error rolls back, and one that commits
/// anyway still holds no flag.
///
/// # Errors
/// [`RecordStoreError::DeleteGuardOutsideTransaction`] when there is no open
/// transaction (a flag committed on its own would let every later delete
/// through), the error of `body`, or [`RecordStoreError::Database`] when the
/// flag cannot be written or cleared.
pub(in crate::records) fn with_deletes<T>(
    connection: &Connection,
    body: impl FnOnce() -> Result<T, RecordStoreError>,
) -> Result<T, RecordStoreError> {
    if connection.is_autocommit() {
        return Err(RecordStoreError::DeleteGuardOutsideTransaction);
    }
    {
        // Only these two statements may write the flag table; see `connection_lock`.
        let _window = connection_lock::FlagWriteWindow::open(connection)?;
        connection.execute(
            &format!("INSERT INTO {DELETE_FLAG_TABLE} (singleton) VALUES (1)"),
            [],
        )?;
    }
    let outcome = body();
    let cleared = connection_lock::FlagWriteWindow::open(connection).and_then(|_window| {
        connection
            .execute(&format!("DELETE FROM {DELETE_FLAG_TABLE}"), [])
            .map_err(RecordStoreError::from)
    });
    let value = outcome?;
    cleared?;
    Ok(value)
}
