// SPDX-License-Identifier: AGPL-3.0-only
//! The schema number of the mailbox database and the registry tables that
//! belong to it (ADR 0021 section 2.12, spec section 4.5.11).
//!
//! The schema number is `PRAGMA user_version`. This node reads and writes one
//! schema, [`SCHEMA_VERSION`] (the registry tables here, the blob tables of
//! `blobs::SCHEMA` and the confirm tables of `confirm::SCHEMA`). A new file
//! (number `0` and nothing in it) is created directly at that layout. Every other
//! database is refused and left exactly as it is: v1 is a greenfield (spec
//! section 0), so there is no step from an older layout and no migration. An
//! operator who meets the refusal starts from an empty data directory.

use rusqlite::{Connection, TransactionBehavior};

use crate::store::StoreError;

/// The schema number this node writes and reads.
pub(super) const SCHEMA_VERSION: i64 = 5;

/// Tables owned by the registry (schema 5).
///
/// The version is 8 bytes big-endian because `SQLite` integers are signed 64-bit
/// and a version is a `u64`. Keys and the signature are the exact bytes of the
/// record; they are re-parsed with `pigeon-crypto` on every read.
///
/// `admission_tokens` holds one row per single-use admission token the owner
/// issued and nobody has spent: the hash of the token (`pigeon-crypto`
/// `AdmissionToken::hash`, never the token) and the millisecond it expires at.
/// There is no other column, so no row names the mailbox that spent a token
/// (ADR 0021 section 2.3.1).
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS mailbox_registrations (
    mailbox_id         BLOB PRIMARY KEY,
    mailbox_public_key BLOB NOT NULL,
    version            BLOB NOT NULL,
    write_public_key   BLOB NOT NULL,
    signature          BLOB NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS mailbox_tombstones (
    mailbox_id      BLOB PRIMARY KEY,
    highest_version BLOB NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS admission_tokens (
    hash          BLOB PRIMARY KEY CHECK (length(hash) = 32),
    expires_at_ms INTEGER NOT NULL
) WITHOUT ROWID;
";

/// What the file is: a database of this node's schema, or an empty file.
#[derive(PartialEq, Eq)]
enum Layout {
    /// Schema [`SCHEMA_VERSION`].
    Current,
    /// Number `0` and no object: a new file, created by [`prepare`].
    New,
}

/// The schema number of the database (`PRAGMA user_version`).
fn schema_number(conn: &Connection) -> Result<i64, StoreError> {
    Ok(conn.query_row("PRAGMA user_version", [], |row| row.get(0))?)
}

/// Whether the file holds no object of its own (table, index, view or trigger):
/// the objects `SQLite` keeps for itself (names that start with `sqlite_`) do
/// not count.
fn is_empty(conn: &Connection) -> Result<bool, StoreError> {
    Ok(conn.query_row(
        "SELECT NOT EXISTS (SELECT 1 FROM sqlite_master WHERE substr(name, 1, 7) <> 'sqlite_')",
        [],
        |row| row.get(0),
    )?)
}

fn unsupported(found: i64) -> StoreError {
    StoreError::UnsupportedSchema {
        found,
        supported: SCHEMA_VERSION,
    }
}

/// Reads what the database is without writing anything. Any number other than
/// [`SCHEMA_VERSION`] is refused, `0` too unless the file is empty: a
/// database written by an older or newer node, or a file this node never
/// wrote, is not read by guessing at its layout.
fn layout(conn: &Connection) -> Result<Layout, StoreError> {
    let number = schema_number(conn)?;
    if number == SCHEMA_VERSION {
        Ok(Layout::Current)
    } else if number == 0 && is_empty(conn)? {
        Ok(Layout::New)
    } else {
        Err(unsupported(number))
    }
}

/// Refuses a database that is neither of schema [`SCHEMA_VERSION`] nor a new
/// file, without writing anything: it is left exactly as it is (journal mode,
/// tables and data).
///
/// # Errors
/// [`StoreError`] when the database fails or has an unsupported schema number.
pub(super) fn refuse_unknown_schema(conn: &Connection) -> Result<(), StoreError> {
    layout(conn).map(drop)
}

/// Refuses every database that is not already of schema [`SCHEMA_VERSION`], a
/// new or empty file included, without writing anything: the admission-token
/// commands only work on the registry a running node made.
///
/// # Errors
/// [`StoreError`] when the database fails or its schema number is not
/// [`SCHEMA_VERSION`].
pub(super) fn require_current(conn: &Connection) -> Result<(), StoreError> {
    match schema_number(conn)? {
        SCHEMA_VERSION => Ok(()),
        found => Err(unsupported(found)),
    }
}

/// Creates the registry tables of a new file and sets the schema number. The
/// blob and confirm tables are created by the caller afterwards.
///
/// [`refuse_unknown_schema`] already refused any other database before any
/// write; the layout is read again here, inside the write transaction, because
/// another process could have changed it in between.
///
/// # Errors
/// [`StoreError`] when the database fails or has an unsupported schema number.
pub(super) fn prepare(conn: &mut Connection) -> Result<(), StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if layout(&tx)? == Layout::New {
        tx.execute_batch(SCHEMA)?;
        tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))?;
    }
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests;
