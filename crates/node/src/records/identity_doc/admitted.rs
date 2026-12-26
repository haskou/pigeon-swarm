// SPDX-License-Identifier: AGPL-3.0-only
//! The identities that entered through this node: one row per
//! account whose first `IdentityDoc` a client submitted and the admission policy
//! took. `max_identities` counts these rows and nothing else, so a record that
//! arrived by replication or by a bridge is never counted (ADR 0014 O6).
//!
//! Every function takes the connection of the caller's open transaction: the
//! count, the check against the quota and the insert of a new row happen under
//! one `BEGIN IMMEDIATE`, so two first documents cannot both take the last place.

use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::Connection;

use crate::records::RecordStoreError;

/// Creates the tables and the triggers if they are missing. The caller is the
/// schema transaction of [`RecordDatabase::open`](crate::records::database::RecordDatabase).
///
/// `admitted_identity_counter` holds exactly one row, the number of rows of
/// `admitted_identities`. The count is read on the shared reader before any
/// signature is checked, so it must cost the same however many identities the
/// node holds: one row by its key, never a scan. Three triggers keep
/// the pieces together inside the statement that changes them, so no code path
/// (a replay, a future purge, a manual repair) can move one and not the others:
/// a new row counts up, a deleted row counts down, and deleting an `IdentityDoc`
/// frees the place of its account unless it still holds handle records (the
/// handle store frees the place when its last record goes).
///
/// A file with the rows but no counter: the counter is then
/// seeded from them once, in the schema transaction that adds the triggers.
pub(in crate::records) fn create_table(connection: &Connection) -> Result<(), RecordStoreError> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS admitted_identities (
            account_id BLOB PRIMARY KEY CHECK (length(account_id) = 32)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS admitted_identity_counter (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            admitted INTEGER NOT NULL CHECK (admitted >= 0)
        );
        INSERT INTO admitted_identity_counter (singleton, admitted)
            SELECT 1, (SELECT count(*) FROM admitted_identities)
            WHERE NOT EXISTS (SELECT 1 FROM admitted_identity_counter);
        CREATE TRIGGER IF NOT EXISTS admitted_identities_count_up
            AFTER INSERT ON admitted_identities
            BEGIN UPDATE admitted_identity_counter SET admitted = admitted + 1; END;
        CREATE TRIGGER IF NOT EXISTS admitted_identities_count_down
            AFTER DELETE ON admitted_identities
            BEGIN UPDATE admitted_identity_counter SET admitted = admitted - 1; END;
        CREATE TRIGGER IF NOT EXISTS identity_docs_free_the_admitted_place
            AFTER DELETE ON identity_docs
            WHEN NOT EXISTS (SELECT 1 FROM handle_records WHERE account_id = OLD.account_id)
            BEGIN DELETE FROM admitted_identities WHERE account_id = OLD.account_id; END;",
    )?;
    Ok(())
}

/// How many identities entered through this node: the counter row, read by its
/// key.
pub(in crate::records) fn count(connection: &Connection) -> Result<u64, RecordStoreError> {
    let admitted: i64 = connection.query_row(
        "SELECT admitted FROM admitted_identity_counter WHERE singleton = 1",
        [],
        |row| row.get(0),
    )?;
    u64::try_from(admitted).map_err(|_| RecordStoreError::InconsistentRow)
}

/// Whether the account has a stored `IdentityDoc`, whoever brought it in: the
/// test for a first document, read in the transaction that stores it.
pub(in crate::records) fn has_document(
    connection: &Connection,
    account_id: &[u8; ACCOUNT_ID_BYTES],
) -> Result<bool, RecordStoreError> {
    Ok(connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM identity_docs WHERE account_id = ?1)",
        [account_id.as_slice()],
        |row| row.get(0),
    )?)
}

/// Whether the account holds a place: it entered through this node, by a first
/// `IdentityDoc` or by a first handle record.
pub(in crate::records) fn is_counted(
    connection: &Connection,
    account_id: &[u8; ACCOUNT_ID_BYTES],
) -> Result<bool, RecordStoreError> {
    Ok(connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM admitted_identities WHERE account_id = ?1)",
        [account_id.as_slice()],
        |row| row.get(0),
    )?)
}

/// Frees the place of the account, if it still holds one: the removal of its records does
/// that already for a place that has any. Only a removal helper may.
pub(in crate::records) fn free(
    connection: &Connection,
    account_id: &[u8; ACCOUNT_ID_BYTES],
) -> Result<(), RecordStoreError> {
    connection.execute(
        "DELETE FROM admitted_identities WHERE account_id = ?1",
        [account_id.as_slice()],
    )?;
    Ok(())
}

/// Counts the account as one that entered through this node; the insert moves
/// the counter (trigger), and an account that is already counted moves nothing.
pub(in crate::records) fn record(
    connection: &Connection,
    account_id: &[u8; ACCOUNT_ID_BYTES],
) -> Result<(), RecordStoreError> {
    connection.execute(
        "INSERT OR IGNORE INTO admitted_identities (account_id) VALUES (?1)",
        [account_id.as_slice()],
    )?;
    Ok(())
}
