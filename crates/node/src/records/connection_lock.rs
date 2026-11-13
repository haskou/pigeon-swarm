// SPDX-License-Identifier: AGPL-3.0-only
//! The lock on the records connections (PS-767): once a file is open, the
//! connection refuses, at the time a statement is prepared, everything that
//! would switch the delete guards off or write around them.
//!
//! - every schema change, `ATTACH`, `DETACH` and every `PRAGMA` that sets a value
//!   (`recursive_triggers`, `query_only`, `writable_schema`);
//! - every write to the flag table except the two statements of
//!   [`super::delete_guard::with_deletes`], which open a [`FlagWriteWindow`] for
//!   their own connection around exactly those statements: each locked
//!   connection holds a token in a `TEMP` table (a table of that connection
//!   alone) and its authorizer honours only a window opened with that token, so
//!   another connection on the same thread stays refused;
//! - every write to the quota counter except the one a count trigger issues
//!   (the authorizer is told the innermost trigger of an access);
//! - every write to a SQLite table (`sqlite_sequence` and the like): SQLite's own
//!   `AUTOINCREMENT` bookkeeping is not authorized and is not affected.
//!
//! SQLite's defensive mode is on as well. The lock is installed after the
//! schema and the `PRAGMA`s of the open are set.

use std::cell::Cell;
use std::sync::atomic::{AtomicI64, Ordering};

use rusqlite::Connection;
use rusqlite::config::DbConfig;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

use super::RecordStoreError;
use super::delete_guard::DELETE_FLAG_TABLE;

/// The table that counts the identities admitted through this node. Only its
/// count triggers may write it, or a statement could reset the quota.
pub(super) const COUNTER_TABLE: &str = "admitted_identity_counter";

/// The triggers that write [`COUNTER_TABLE`] (`identity_doc::admitted`).
pub(super) const COUNTER_TRIGGERS: [&str; 2] = [
    "admitted_identities_count_up",
    "admitted_identities_count_down",
];

/// The `TEMP` table that holds the token of the connection. A caller cannot
/// write it: the lock refuses (see [`authorize_write`]).
const TOKEN_TABLE: &str = "record_connection_token";

/// The next token to hand to a locked connection; never reused in a process.
static NEXT_TOKEN: AtomicI64 = AtomicI64::new(1);

thread_local! {
    /// The token of the connection whose [`FlagWriteWindow`] is open on this
    /// thread, if any. Statements are prepared, and so authorized, on the
    /// thread that runs them.
    static OPEN_WINDOW: Cell<Option<i64>> = const { Cell::new(None) };
}

/// While it lives, the authorizer of one connection lets the flag table be
/// written on this thread. Only `with_deletes` opens one, around its two
/// statements.
pub(super) struct FlagWriteWindow;

impl FlagWriteWindow {
    /// Opens the window for `connection`. A connection that is not locked (the
    /// tests' plain connections) has no authorizer and needs none.
    ///
    /// # Errors
    /// [`RecordStoreError::Database`] when the token cannot be read.
    pub(super) fn open(connection: &Connection) -> Result<Self, RecordStoreError> {
        if let Some(token) = token_of(connection)? {
            OPEN_WINDOW.with(|window| window.set(Some(token)));
        }
        Ok(Self)
    }
}

impl Drop for FlagWriteWindow {
    fn drop(&mut self) {
        OPEN_WINDOW.with(|window| window.set(None));
    }
}

/// The token of a locked writer, or `None` for a connection without one.
fn token_of(connection: &Connection) -> Result<Option<i64>, RecordStoreError> {
    let present: bool = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM temp.sqlite_master WHERE type = 'table' AND name = ?1)",
        [TOKEN_TABLE],
        |row| row.get(0),
    )?;
    if !present {
        return Ok(None);
    }
    let token = connection.query_row(
        &format!("SELECT token FROM temp.{TOKEN_TABLE}"),
        [],
        |row| row.get(0),
    )?;
    Ok(Some(token))
}

/// Locks the connection for writes: gives it a token, turns on the defensive
/// mode and installs the authorizer.
///
/// # Errors
/// [`RecordStoreError::Database`] when SQLite refuses a step.
pub(super) fn lock_writer(connection: &mut Connection) -> Result<(), RecordStoreError> {
    let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
    connection.execute_batch(&format!(
        "CREATE TEMP TABLE {TOKEN_TABLE} (token INTEGER NOT NULL);
         INSERT INTO temp.{TOKEN_TABLE} (token) VALUES ({token});"
    ))?;
    install(connection, token)
}

/// Locks the read-only connection. It has no token: it is `query_only` and no
/// helper runs on it, so no window ever matches it.
///
/// # Errors
/// [`RecordStoreError::Database`] when SQLite refuses a step.
pub(super) fn lock_reader(connection: &mut Connection) -> Result<(), RecordStoreError> {
    install(connection, NEXT_TOKEN.fetch_add(1, Ordering::Relaxed))
}

fn install(connection: &mut Connection, token: i64) -> Result<(), RecordStoreError> {
    connection.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    connection.authorizer(Some(move |context: AuthContext<'_>| {
        authorize(context, token)
    }))?;
    Ok(())
}

/// The statements a locked connection runs: reads, transactions, functions,
/// `PRAGMA` reads and writes to the tables that are not special. Everything
/// else (schema changes, `ATTACH`, `DETACH`, `ANALYZE`, `REINDEX`, a `PRAGMA`
/// with a value, and any action a newer SQLite adds) is refused.
fn authorize(context: AuthContext<'_>, token: i64) -> Authorization {
    match context.action {
        AuthAction::Pragma {
            pragma_value: Some(_),
            ..
        } => Authorization::Deny,
        AuthAction::Insert { table_name }
        | AuthAction::Update { table_name, .. }
        | AuthAction::Delete { table_name } => authorize_write(table_name, context.accessor, token),
        AuthAction::Pragma { .. }
        | AuthAction::Select
        | AuthAction::Read { .. }
        | AuthAction::Transaction { .. }
        | AuthAction::Savepoint { .. }
        | AuthAction::Function { .. }
        | AuthAction::Recursive => Authorization::Allow,
        _ => Authorization::Deny,
    }
}

/// A write to `table`, issued by `accessor` (the innermost trigger, or `None`
/// for a statement from the caller) on the connection with `token`. Names are
/// compared without case: SQLite does not distinguish it.
fn authorize_write(table: &str, accessor: Option<&str>, token: i64) -> Authorization {
    let reserved = table
        .get(..7)
        .is_some_and(|start| start.eq_ignore_ascii_case("sqlite_"))
        || table.eq_ignore_ascii_case(TOKEN_TABLE);
    let allowed = if reserved {
        false
    } else if table.eq_ignore_ascii_case(DELETE_FLAG_TABLE) {
        OPEN_WINDOW.with(Cell::get) == Some(token)
    } else if table.eq_ignore_ascii_case(COUNTER_TABLE) {
        accessor.is_some_and(|trigger| {
            COUNTER_TRIGGERS
                .iter()
                .any(|counter_trigger| trigger.eq_ignore_ascii_case(counter_trigger))
        })
    } else {
        true
    };
    if allowed {
        Authorization::Allow
    } else {
        Authorization::Deny
    }
}
