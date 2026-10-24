// SPDX-License-Identifier: AGPL-3.0-only
//! The registry tables of the `SQLite` adapter and the step from the v0 schema
//! to schema v2 (ADR 0021 section 2.12).
//!
//! **Schema v0** (`/pigeon/mailbox/0`) had one table, `mailbox_keys`: a mailbox
//! id and a device authentication key. **Schema v2** has `mailbox_registrations`
//! (the signed record of ADR 0021 section 2.3) and `mailbox_tombstones` (the
//! version floor that outlives a removed registration). The schema number is
//! `PRAGMA user_version`: `0` is a database that was never stepped (a new file,
//! or a v0 database), `2` is this layout.
//!
//! v1 is a greenfield (spec §0): nothing is released and a v0 row is a mailbox
//! registered with a device key, development data only. Opening a v0 database
//! drops every v0 registration together with the blobs of those mailboxes, in
//! one transaction, and logs it once at warn level (no id, only counts). Later
//! opens see schema 2 and log nothing.

use rusqlite::{Connection, TransactionBehavior};

use crate::store::StoreError;

/// The schema number this node writes and reads.
pub(super) const SCHEMA_VERSION: i64 = 2;

/// Tables owned by the registry (schema v2).
///
/// The version is 8 bytes big-endian because `SQLite` integers are signed 64-bit
/// and a version is a `u64`. Keys and the signature are the exact bytes of the
/// record; they are re-parsed with `pigeon-crypto` on every read.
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
";

/// What dropping the v0 registry removed, for the one warn line.
struct DroppedV0 {
    registrations: u64,
    blobs: u64,
}

/// The schema number of the database (`PRAGMA user_version`).
fn schema_number(conn: &Connection) -> Result<i64, StoreError> {
    Ok(conn.query_row("PRAGMA user_version", [], |row| row.get(0))?)
}

fn unsupported(number: i64) -> StoreError {
    StoreError(format!(
        "unsupported mailbox database schema {number}: this node reads schema {SCHEMA_VERSION}"
    ))
}

/// Refuses a database whose schema number is neither `0` (new, or v0) nor
/// [`SCHEMA_VERSION`], without writing anything: a database from a newer or
/// older node is left exactly as it is (journal mode, tables and data).
///
/// # Errors
/// [`StoreError`] when the database fails or has an unsupported schema number.
pub(super) fn refuse_unknown_schema(conn: &Connection) -> Result<(), StoreError> {
    match schema_number(conn)? {
        0 | SCHEMA_VERSION => Ok(()),
        other => Err(unsupported(other)),
    }
}

/// Brings the registry tables to schema v2, dropping a v0 registry on the way.
///
/// The `blobs` table must already exist. A database from a newer node (a
/// schema number above 2, or one this node never wrote) is refused:
/// guessing at its layout could register or read the wrong thing.
/// [`refuse_unknown_schema`] already did so before any write; the number is
/// read again here, inside the write transaction, because another process
/// could have changed it in between.
///
/// # Errors
/// [`StoreError`] when the database fails or has an unsupported schema number.
pub(super) fn prepare(conn: &mut Connection) -> Result<(), StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version = schema_number(&tx)?;
    let dropped = match version {
        SCHEMA_VERSION => None,
        0 => drop_v0_registry(&tx)?,
        other => return Err(unsupported(other)),
    };
    if version != SCHEMA_VERSION {
        tx.execute_batch(SCHEMA)?;
        tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))?;
    }
    tx.commit()?;
    if let Some(dropped) = dropped {
        // After the commit, so the line means the registry really was dropped.
        // Only counts: a mailbox id is never logged (ADR 0021 section 2.1).
        tracing::warn!(
            registrations = dropped.registrations,
            blobs = dropped.blobs,
            "dropped the v0 mailbox registry and the blobs of its mailboxes \
             (schema 0 to {SCHEMA_VERSION}, ADR 0021 section 2.12)"
        );
    }
    Ok(())
}

/// Deletes the v0 registrations and their blobs. `None` when there is no v0
/// table, which is a new database.
fn drop_v0_registry(tx: &rusqlite::Transaction<'_>) -> Result<Option<DroppedV0>, StoreError> {
    let has_v0_table: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'mailbox_keys')",
        [],
        |row| row.get(0),
    )?;
    if !has_v0_table {
        return Ok(None);
    }
    let registrations: i64 =
        tx.query_row("SELECT COUNT(*) FROM mailbox_keys", [], |row| row.get(0))?;
    let blobs = tx.execute(
        "DELETE FROM blobs WHERE mailbox_id IN (SELECT mailbox_id FROM mailbox_keys)",
        [],
    )?;
    tx.execute_batch("DROP TABLE mailbox_keys;")?;
    Ok(Some(DroppedV0 {
        registrations: u64::try_from(registrations).unwrap_or(0),
        blobs: blobs as u64,
    }))
}

#[cfg(test)]
mod tests;
