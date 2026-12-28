// SPDX-License-Identifier: AGPL-3.0-only
//! The table of the handle store and its triggers.
//!
//! One row per (network, index kind, index key, account): the received record
//! bytes of the highest accepted version of that account under that key, an
//! entry or a withdrawal (spec 3.6.4, "Slots per key"). The version is read
//! back from the record, never kept as a second number; `published_at` is a
//! column only so that expiry and the counts are index scans.
//!
//! Two things are kept true by triggers, inside the statement that changes a row.
//! The place that an account holds in `admitted_identities` is freed when the
//! account's last handle record is deleted and it has no `IdentityDoc` (the
//! delete of an `IdentityDoc` does the same, see `identity_doc::admitted`); the
//! put of a record takes it again when its own purge freed it (`publication`).
//! `handle_network_bytes` holds, for each network, the encoded bytes of every row
//! of the table, expired rows not yet purged included: the share check
//! (spec 3.6.4) reads it by its key before any signature, never a scan of the
//! network. Only these triggers may write it (`connection_lock`).

use rusqlite::Connection;

use crate::records::RecordStoreError;

/// Creates the table, its indexes and its triggers if they are missing.
/// `identity_docs` and `admitted_identities` exist by the time a trigger fires.
pub(in crate::records) fn create_table(connection: &Connection) -> Result<(), RecordStoreError> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS handle_records (
            network_id   BLOB NOT NULL CHECK (length(network_id) BETWEEN 1 AND 255),
            index_kind   INTEGER NOT NULL CHECK (index_kind IN (1, 2)),
            index_key    BLOB NOT NULL CHECK (length(index_key) = 32),
            account_id   BLOB NOT NULL CHECK (length(account_id) = 32),
            published_at INTEGER NOT NULL CHECK (published_at >= 0),
            record       BLOB NOT NULL,
            PRIMARY KEY (network_id, index_kind, index_key, account_id)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS handle_network_bytes (
            network_id BLOB PRIMARY KEY CHECK (length(network_id) BETWEEN 1 AND 255),
            bytes      INTEGER NOT NULL CHECK (bytes >= 0)
        ) WITHOUT ROWID;
        CREATE TRIGGER IF NOT EXISTS handle_records_count_bytes_up
            AFTER INSERT ON handle_records
            BEGIN
                INSERT INTO handle_network_bytes (network_id, bytes)
                    VALUES (NEW.network_id, length(NEW.record))
                    ON CONFLICT (network_id) DO UPDATE SET bytes = bytes + length(NEW.record);
            END;
        CREATE TRIGGER IF NOT EXISTS handle_records_count_bytes_change
            AFTER UPDATE ON handle_records
            BEGIN
                UPDATE handle_network_bytes
                    SET bytes = bytes - length(OLD.record) + length(NEW.record)
                    WHERE network_id = NEW.network_id;
            END;
        CREATE TRIGGER IF NOT EXISTS handle_records_count_bytes_down
            AFTER DELETE ON handle_records
            BEGIN
                UPDATE handle_network_bytes
                    SET bytes = bytes - length(OLD.record)
                    WHERE network_id = OLD.network_id;
            END;
        CREATE INDEX IF NOT EXISTS handle_records_by_account
            ON handle_records (account_id, network_id);
        CREATE INDEX IF NOT EXISTS handle_records_by_expiry
            ON handle_records (published_at);
        CREATE TRIGGER IF NOT EXISTS handle_records_free_the_admitted_place
            AFTER DELETE ON handle_records
            WHEN NOT EXISTS (SELECT 1 FROM handle_records WHERE account_id = OLD.account_id)
                AND NOT EXISTS (SELECT 1 FROM identity_docs WHERE account_id = OLD.account_id)
            BEGIN DELETE FROM admitted_identities WHERE account_id = OLD.account_id; END;",
    )?;
    Ok(())
}
