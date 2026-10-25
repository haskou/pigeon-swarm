// SPDX-License-Identifier: AGPL-3.0-only
//! The schema number and the steps that bring a mailbox database to the layout
//! this node reads (ADR 0021 section 2.12).
//!
//! **Schema v0** (`/pigeon/mailbox/0`) had `mailbox_keys` (a mailbox id and a
//! device authentication key) and blobs without a write proof. **Schema v2** has
//! `mailbox_registrations` (the signed record of ADR 0021 section 2.3) and
//! `mailbox_tombstones` (the version floor that outlives a removed
//! registration), and still stores blobs without a proof. **Schema v3** (this
//! node) stores every blob with its `SHA-256` digest and the 72-byte write proof
//! that admitted it (section 2.5 step 8). The schema number is
//! `PRAGMA user_version`: `0` is a database that was never stepped (a new file,
//! or a v0 database), `2` and `3` are those layouts.
//!
//! v1 is a greenfield (spec §0): nothing is released and a row of an older
//! schema is development data only. A blob stored without a write proof cannot
//! be verified by a replica and was not admitted by a write check, so opening a
//! database of schema 0 or 2 drops every such blob, and with schema 0 every v0
//! registration, in one transaction, and logs it once at warn level (no id, only
//! counts). Later opens see schema 3 and log nothing.

use rusqlite::{Connection, TransactionBehavior};

use crate::store::StoreError;

/// The schema number this node writes and reads.
pub(super) const SCHEMA_VERSION: i64 = 3;

/// The schema number of the layout without write proofs, which this node steps
/// from (together with `0`).
const SCHEMA_WITHOUT_PROOFS: i64 = 2;

/// Tables owned by the registry (schema v2 and v3).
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

/// What the step removed, for the one warn line.
#[derive(Default)]
struct Dropped {
    /// Registrations of the v0 registry, when there was one.
    registrations: Option<u64>,
    /// Blobs stored without a write proof.
    blobs: u64,
}

impl Dropped {
    /// Whether the step removed or looked at anything worth a warning: a v0
    /// registry (even an empty one) or at least one blob.
    fn is_worth_a_line(&self) -> bool {
        self.registrations.is_some() || self.blobs > 0
    }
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

/// Whether `number` is a schema this node knows how to read or step from.
const fn is_known(number: i64) -> bool {
    matches!(number, 0 | SCHEMA_WITHOUT_PROOFS | SCHEMA_VERSION)
}

/// Refuses a database whose schema number is not one this node reads or steps
/// from (`0`, `2` or [`SCHEMA_VERSION`]), without writing anything: a database
/// from a newer node (or one this node never wrote) is left exactly as it is
/// (journal mode, tables and data).
///
/// # Errors
/// [`StoreError`] when the database fails or has an unsupported schema number.
pub(super) fn refuse_unknown_schema(conn: &Connection) -> Result<(), StoreError> {
    let number = schema_number(conn)?;
    if is_known(number) {
        Ok(())
    } else {
        Err(unsupported(number))
    }
}

/// Brings the database to schema v3, dropping a v0 registry and every blob that
/// has no write proof on the way. The blob tables of the new layout are
/// created by the caller afterwards.
///
/// A database from a newer node (a schema number this node never wrote) is
/// refused: guessing at its layout could register or read the wrong thing.
/// [`refuse_unknown_schema`] already did so before any write; the number is
/// read again here, inside the write transaction, because another process
/// could have changed it in between.
///
/// # Errors
/// [`StoreError`] when the database fails or has an unsupported schema number.
pub(super) fn prepare(conn: &mut Connection) -> Result<(), StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version = schema_number(&tx)?;
    if !is_known(version) {
        return Err(unsupported(version));
    }
    let mut dropped = Dropped::default();
    if version != SCHEMA_VERSION {
        dropped.registrations = drop_v0_registry(&tx)?;
        dropped.blobs = drop_blobs_without_proofs(&tx)?;
        tx.execute_batch(SCHEMA)?;
        tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))?;
    }
    tx.commit()?;
    if dropped.is_worth_a_line() {
        // After the commit, so the line means the data really was dropped.
        // Only counts: a mailbox id is never logged (ADR 0021 section 2.1).
        // The text differs per schema so an operator of a schema 2 database is
        // not told that registrations were lost: they were kept.
        if version == SCHEMA_WITHOUT_PROOFS {
            tracing::warn!(
                blobs = dropped.blobs,
                "dropped the blobs stored without a write proof; registrations and \
                 tombstones are kept (schema {version} to {SCHEMA_VERSION}, ADR 0021 \
                 sections 2.5 and 2.12)"
            );
        } else {
            tracing::warn!(
                registrations = dropped.registrations.unwrap_or(0),
                blobs = dropped.blobs,
                "dropped the v0 mailbox registry and the blobs stored without a write \
                 proof (schema {version} to {SCHEMA_VERSION}, ADR 0021 sections 2.5 and 2.12)"
            );
        }
    }
    Ok(())
}

/// Deletes the v0 registrations. `None` when there is no v0 table, which is a
/// new database or one that was already stepped.
fn drop_v0_registry(tx: &rusqlite::Transaction<'_>) -> Result<Option<u64>, StoreError> {
    if !table_exists(tx, "mailbox_keys")? {
        return Ok(None);
    }
    let registrations: i64 =
        tx.query_row("SELECT COUNT(*) FROM mailbox_keys", [], |row| row.get(0))?;
    tx.execute_batch("DROP TABLE mailbox_keys;")?;
    Ok(Some(u64::try_from(registrations).unwrap_or(0)))
}

/// Drops a `blobs` table that has no write proof column and returns how many
/// blobs were in it. A new database has no such table; a table of the new
/// layout is kept.
fn drop_blobs_without_proofs(tx: &rusqlite::Transaction<'_>) -> Result<u64, StoreError> {
    if !table_exists(tx, "blobs")? || has_proof_column(tx)? {
        return Ok(0);
    }
    let blobs: i64 = tx.query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get(0))?;
    tx.execute_batch("DROP TABLE blobs;")?;
    Ok(u64::try_from(blobs).unwrap_or(0))
}

fn table_exists(tx: &rusqlite::Transaction<'_>, name: &str) -> Result<bool, StoreError> {
    Ok(tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        [name],
        |row| row.get(0),
    )?)
}

fn has_proof_column(tx: &rusqlite::Transaction<'_>) -> Result<bool, StoreError> {
    Ok(tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM pragma_table_info('blobs') WHERE name = 'proof')",
        [],
        |row| row.get(0),
    )?)
}

#[cfg(test)]
mod tests;
