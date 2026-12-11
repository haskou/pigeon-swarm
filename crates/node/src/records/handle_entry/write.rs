// SPDX-License-Identifier: AGPL-3.0-only
//! The one write path of the handle store. Every change of a row of
//! `handle_records` is a [`HandleChange`] given to [`apply`]: a put takes a
//! [`VerifiedHandleEntry`], so no bytes reach the table that did not pass both
//! signatures; the removal of an account is the owner's act (the same helper as
//! the removal of its `IdentityDoc`). No other function of this crate runs an
//! `INSERT`, an `UPDATE` or a `DELETE` on the table; review holds that. What
//! the types hold: [`apply`] and [`HandleChange`] are `pub(super)`, so only the
//! handle store calls them, and a put needs a [`VerifiedHandleEntry`]. A delete
//! or a key change outside a removal or purge helper is refused by the delete
//! guard triggers. The guard of the write path is a required method of
//! `Publication`, and `write_path::publish` calls it before every store.
//!
//! A put is an upsert, never a delete and an insert: a replacement under the
//! same key keeps its row. Expiry is applied here too, on a bounded number of
//! rows per put, so the table does not grow with records that are never served.

use pigeon_crypto::identity_records::handle_entry::VerifiedHandleEntry;
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::{Transaction, params};

use super::rows::{column, kind_code};
use crate::records::{RecordStoreError, delete_guard};

/// Most expired rows a purge deletes, oldest first. A bound on the work of one
/// write; the rows left are deleted by the puts that follow, and none is served
/// meanwhile.
const EXPIRED_ROWS_PER_PUT: i64 = 64;

/// A change of the table.
#[derive(Clone, Copy)]
pub(super) enum HandleChange<'a> {
    /// Store a verified record under its own key.
    Put {
        /// The record that both signatures verified.
        entry: &'a VerifiedHandleEntry,
        /// The oldest `published_at` that is still live: rows before it are
        /// expired and may be deleted.
        cutoff: u64,
    },
    /// Delete a bounded number of expired rows (a node at its identity limit
    /// frees the places of accounts whose records all expired).
    Purge {
        /// The oldest `published_at` that is still live.
        cutoff: u64,
    },
    /// Delete every record of an account (the owner removed the account).
    RemoveAccount(&'a [u8; ACCOUNT_ID_BYTES]),
}

/// Applies `change` inside `transaction`.
///
/// # Errors
/// [`RecordStoreError::Database`] when a statement fails; the caller rolls the
/// transaction back.
pub(super) fn apply(
    transaction: &Transaction<'_>,
    change: HandleChange<'_>,
) -> Result<(), RecordStoreError> {
    match change {
        HandleChange::Put { entry, cutoff } => {
            apply(transaction, HandleChange::Purge { cutoff })?;
            transaction.execute(
                "INSERT INTO handle_records
                    (network_id, index_kind, index_key, account_id, published_at, record)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (network_id, index_kind, index_key, account_id) DO UPDATE SET
                    published_at = excluded.published_at, record = excluded.record",
                params![
                    entry.network_id().as_bytes(),
                    kind_code(entry.index_key().kind()),
                    entry.index_key().as_bytes().as_slice(),
                    entry.account_id().as_bytes().as_slice(),
                    column(entry.published_at())?,
                    entry.bytes(),
                ],
            )?;
        }
        // The purge is a helper of its own: the guards of the file let only a
        // helper delete.
        HandleChange::Purge { cutoff } => delete_guard::with_deletes(transaction, || {
            transaction.execute(
                "DELETE FROM handle_records
                 WHERE (network_id, index_kind, index_key, account_id) IN (
                    SELECT network_id, index_kind, index_key, account_id FROM handle_records
                    WHERE published_at < ?1 ORDER BY published_at LIMIT ?2)",
                params![column(cutoff)?, EXPIRED_ROWS_PER_PUT],
            )?;
            Ok(())
        })?,
        HandleChange::RemoveAccount(account_id) => {
            transaction.execute(
                "DELETE FROM handle_records WHERE account_id = ?1",
                [account_id.as_slice()],
            )?;
        }
    }
    Ok(())
}
