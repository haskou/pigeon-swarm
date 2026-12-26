// SPDX-License-Identifier: AGPL-3.0-only
//! The accounts that the commands of the owner changed (ADR 0039 section 2.3). A command
//! writes the account here in the transaction of its change, and the running node looks
//! for new rows ([`MemberWatch`](super::members::MemberWatch)). `PRAGMA data_version` would
//! not do: it moves at every write of the node itself.

use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::{Connection, Transaction};

use super::{RecordStoreError, delete_guard};

/// How many rows stay: a node that is further behind reads every account again.
pub(super) const KEPT: i64 = 1_024;

/// What the table says to who has read up to a place.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum News {
    /// The rows after the place, in order, each with its own place.
    Rows(Vec<(i64, [u8; ACCOUNT_ID_BYTES])>),
    /// Rows that came after the place are gone.
    Gap,
}

/// Creates the table if it is missing.
pub(super) fn create_table(connection: &Connection) -> Result<(), RecordStoreError> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS member_changes (
            seq INTEGER PRIMARY KEY,
            account_id BLOB NOT NULL CHECK (length(account_id) = 32)
        );",
    )?;
    Ok(())
}

/// Writes that `account_id` changed, inside the transaction of the change. The newest
/// row always stays, so `SQLite` gives the next one the next number.
pub(super) fn record(
    transaction: &Transaction<'_>,
    account_id: &[u8; ACCOUNT_ID_BYTES],
) -> Result<(), RecordStoreError> {
    transaction.execute(
        "INSERT INTO member_changes (account_id) VALUES (?1)",
        [account_id.as_slice()],
    )?;
    let oldest_kept = newest(transaction)? - KEPT;
    delete_guard::with_deletes(transaction, || {
        transaction.execute("DELETE FROM member_changes WHERE seq <= ?1", [oldest_kept])?;
        Ok(())
    })
}

/// The place of the newest row, 0 for an empty table.
pub(super) fn newest(connection: &Connection) -> Result<i64, RecordStoreError> {
    Ok(connection.query_row(
        "SELECT coalesce(max(seq), 0) FROM member_changes",
        [],
        |row| row.get(0),
    )?)
}

/// What came after `place`. The numbers of the rows have no hole, so a first row that is
/// not the next one says that rows are gone.
pub(super) fn after(connection: &Connection, place: i64) -> Result<News, RecordStoreError> {
    let mut statement = connection
        .prepare("SELECT seq, account_id FROM member_changes WHERE seq > ?1 ORDER BY seq")?;
    let rows = statement
        .query_map([place], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<Vec<(i64, _)>, _>>()?;
    let gap = rows.first().is_some_and(|(first, _)| *first != place + 1);
    Ok(if gap { News::Gap } else { News::Rows(rows) })
}

#[cfg(test)]
mod tests;
