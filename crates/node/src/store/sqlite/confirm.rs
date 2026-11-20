// SPDX-License-Identifier: AGPL-3.0-only
//! The confirm state of the `SQLite` adapter (ADR 0021 section 2.8): the floor
//! and the confirmed set of each mailbox, in the same file and under the same
//! lock as the blobs, so a confirm deletes a blob and records its digest in one
//! transaction.
//!
//! **One step.** [`ConfirmState::apply`] raises the floor to
//! `max(floor, confirm_ts - 2 W)`, deletes the named blobs of this mailbox (and
//! only this one), prunes the entries whose `confirm_ts` is past the retention
//! `max(3 W, H)`, inserts the new digests (a digest never stored is inserted
//! too; an entry already there is never refreshed) and evicts the oldest
//! entries by `(confirm_ts, seq)` until the set fits: at most
//! `max_blobs_per_mailbox` entries, and the blobs plus
//! [`CONFIRMED_ENTRY_BYTES`] per entry within the mailbox's byte cap. All of it
//! is one `Immediate` transaction under the store mutex, and the byte counters
//! move only after the commit (PS-949 holder H4), so a failure changes nothing.
//! A confirm is never refused for room: it must always be able to delete.
//!
//! **A replay writes nothing.** Before any transaction, a plain read decides
//! whether the confirm changes anything (a higher floor, a held blob, an entry
//! to insert); one that does not opens no transaction and commits nothing, so a
//! node replaying a confirm it saw forces no commit (holder SL-HOLD-PS162 H6,
//! L5). The read holds the store mutex for `2n + 1` primary-key reads (`n <= 64`
//! named digests) in every shape, a replay after a prune or an eviction too, and
//! reads no count over the set. Expired entries are pruned, and old ones
//! evicted, only by the next confirm of that mailbox that changes something.
//!
//! **The eviction watermark.** The transaction that evicts raises the mailbox's
//! `evicted_up_to_ms` to the newest `confirm_ts` among the entries it deleted,
//! the confirm's own new entries included; it never goes down. A confirm inserts
//! an entry only when it is kept, newer than the watermark and not in the set;
//! at or below the watermark it inserts nothing (its deletes and its floor still
//! apply). So a replay of an evicted confirm cannot refill the set and push
//! other entries out, and the plan above can tell it from a confirm that
//! changes something without counting entries.
//! **Times are 8-byte big-endian blobs**, like the record versions of the
//! registry: `SQLite` integers are signed 64-bit, a `confirm_ts` is a `u64`, and
//! big-endian bytes compare in the order of the numbers.

use std::collections::HashMap;

use pigeon_crypto::mailbox_write_proof::BlobDigest;
use pigeon_proto::mailbox_id::MailboxId;
use rusqlite::{Connection, OptionalExtension as _, Transaction, TransactionBehavior, params};

mod plan;

use plan::{Change, Plan, Room, blob_len, entries_to_evict};

use super::{SqliteInner, SqliteMailboxStore, blobs::StoredBytes};
use crate::{
    mailbox_v1::replay::{CONFIRMED_ENTRY_BYTES, ConfirmHorizon, ConfirmState, VerifiedConfirm},
    store::{StoreError, lock},
};

/// Tables of the confirm state (schema 4, ADR 0021 section 2.8).
///
/// `mailbox_confirm_floors` holds one floor per mailbox that was ever
/// confirmed, and with it the eviction watermark `evicted_up_to_ms`: the
/// largest `confirm_ts` of an entry that the cap evicted (0 before any). `mailbox_confirmed` is the confirmed set: one entry per digest
/// and mailbox (the unique index), with the `confirm_ts` that put it there;
/// `seq` breaks ties between entries of one time, oldest first.
pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS mailbox_confirm_floors (
    mailbox_id BLOB PRIMARY KEY CHECK (length(mailbox_id) = 32),
    floor_ms   BLOB NOT NULL CHECK (length(floor_ms) = 8),
    evicted_up_to_ms BLOB NOT NULL DEFAULT x'0000000000000000'
        CHECK (length(evicted_up_to_ms) = 8)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS mailbox_confirmed (
    seq           INTEGER PRIMARY KEY AUTOINCREMENT,
    mailbox_id    BLOB NOT NULL CHECK (length(mailbox_id) = 32),
    digest        BLOB NOT NULL CHECK (length(digest) = 32),
    confirm_ts_ms BLOB NOT NULL CHECK (length(confirm_ts_ms) = 8)
);
CREATE UNIQUE INDEX IF NOT EXISTS mailbox_confirmed_by_digest
    ON mailbox_confirmed (mailbox_id, digest);
CREATE INDEX IF NOT EXISTS mailbox_confirmed_by_age
    ON mailbox_confirmed (mailbox_id, confirm_ts_ms, seq);
";

fn corrupt(what: &str) -> StoreError {
    StoreError(format!("corrupt database: {what}, refusing to go on"))
}

fn time_from_stored(bytes: &[u8]) -> Result<u64, StoreError> {
    <[u8; 8]>::try_from(bytes)
        .map(u64::from_be_bytes)
        .map_err(|_| corrupt("a confirm time that is not 8 bytes"))
}

/// Adds [`CONFIRMED_ENTRY_BYTES`] per stored entry to the byte totals read at
/// open, with the formula [`ConfirmState::apply`] keeps them by, so the share
/// check of `open` sees what the mailboxes hold and a restart after confirms
/// starts.
///
/// # Errors
/// [`StoreError`] when the query fails or the database is corrupt.
pub(super) fn add_set_bytes(conn: &Connection, stored: &mut StoredBytes) -> Result<(), StoreError> {
    let mut statement =
        conn.prepare("SELECT mailbox_id, COUNT(*) FROM mailbox_confirmed GROUP BY mailbox_id")?;
    let rows = statement.query_map([], |row| {
        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
    })?;
    for row in rows {
        let (mailbox_id, entries) = row?;
        let mailbox_id = MailboxId::from_slice(&mailbox_id)
            .map_err(|_| corrupt("a confirmed entry with a mailbox id that is not 32 bytes"))?;
        let bytes = u64::try_from(entries)
            .ok()
            .and_then(|entries| entries.checked_mul(CONFIRMED_ENTRY_BYTES))
            .ok_or_else(|| corrupt("a confirmed set size that overflows"))?;
        let held = stored.per_mailbox.entry(mailbox_id).or_insert(0);
        *held = held
            .checked_add(bytes)
            .ok_or_else(|| corrupt("a mailbox size that overflows"))?;
        stored.total = stored
            .total
            .checked_add(bytes)
            .ok_or_else(|| corrupt("a total size that overflows"))?;
    }
    Ok(())
}

/// Opens the `Immediate` transaction of a write of the mailbox store. The unit
/// tests count every one ([`SqliteMailboxStore::immediate_begins_on_this_thread`]),
/// which proves that a refused or replayed confirm opens none.
pub(super) fn begin_immediate(conn: &mut Connection) -> rusqlite::Result<Transaction<'_>> {
    begin_probe::note();
    conn.transaction_with_behavior(TransactionBehavior::Immediate)
}

/// The two marks of a mailbox's confirm row, both 0 before its first confirm.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Marks {
    /// The confirm floor: client `Put`s below it are refused.
    pub(super) floor_ms: u64,
    /// The eviction watermark: no confirm at or below it inserts an entry.
    pub(super) evicted_up_to_ms: u64,
}

/// The marks of `mailbox_id`, from its one row.
///
/// # Errors
/// [`StoreError`] when the query fails or a stored mark is corrupt.
pub(super) fn marks_in(conn: &Connection, mailbox_id: &MailboxId) -> Result<Marks, StoreError> {
    let stored: Option<(Vec<u8>, Vec<u8>)> = conn
        .query_row(
            "SELECT floor_ms, evicted_up_to_ms FROM mailbox_confirm_floors WHERE mailbox_id = ?1",
            [mailbox_id.as_bytes().as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    stored.map_or(Ok(Marks::default()), |(floor, evicted)| {
        Ok(Marks {
            floor_ms: time_from_stored(&floor)?,
            evicted_up_to_ms: time_from_stored(&evicted)?,
        })
    })
}

/// The confirm floor of `mailbox_id`; 0 when it was never confirmed.
///
/// # Errors
/// [`StoreError`] when the query fails or the stored floor is corrupt.
pub(super) fn floor_in(conn: &Connection, mailbox_id: &MailboxId) -> Result<u64, StoreError> {
    Ok(marks_in(conn, mailbox_id)?.floor_ms)
}

/// Whether the named digests of `confirm` may enter the set: its entries are
/// kept under the horizon and it is newer than the eviction watermark. At or
/// below the watermark the set already dropped entries of that time or older,
/// so a replay of an evicted confirm cannot push others out again.
fn enters_set(confirm: &VerifiedConfirm<'_>, evicted_up_to_ms: u64) -> bool {
    confirm.is_kept() && confirm.confirm_ts_ms() > evicted_up_to_ms
}

/// The `confirm_ts` of the entry for `digest` in the set of `mailbox_id`, kept
/// or not.
fn entry_time(
    conn: &Connection,
    mailbox_id: &MailboxId,
    digest: &[u8; 32],
) -> Result<Option<u64>, StoreError> {
    let stored: Option<Vec<u8>> = conn
        .query_row(
            "SELECT confirm_ts_ms FROM mailbox_confirmed WHERE mailbox_id = ?1 AND digest = ?2",
            params![mailbox_id.as_bytes().as_slice(), digest.as_slice()],
            |row| row.get(0),
        )
        .optional()?;
    stored.map(|bytes| time_from_stored(&bytes)).transpose()
}

/// Whether `digest` is in the confirmed set of `mailbox_id` and still kept
/// under `horizon`; an entry past it counts as absent before it is pruned.
///
/// # Errors
/// [`StoreError`] when the query fails or the entry is corrupt.
pub(super) fn is_confirmed_in(
    conn: &Connection,
    mailbox_id: &MailboxId,
    digest: &[u8; 32],
    horizon: ConfirmHorizon,
) -> Result<bool, StoreError> {
    Ok(entry_time(conn, mailbox_id, digest)?.is_some_and(|confirm_ts| horizon.keeps(confirm_ts)))
}

fn changed_rows(rows: usize) -> u64 {
    u64::try_from(rows).unwrap_or(u64::MAX)
}

/// The one transaction of a confirm that changes something (module
/// documentation). `mailbox_bytes` is what the mailbox holds before it.
fn write_confirm(
    conn: &mut Connection,
    confirm: &VerifiedConfirm<'_>,
    mailbox_bytes: u64,
    room: Room,
) -> Result<Change, StoreError> {
    let mailbox_id = confirm.mailbox_id().as_bytes().as_slice();
    let tx = begin_immediate(conn)?;
    // `max(floor, confirm_ts - 2 W)`: the stored floor only rises.
    tx.execute(
        "INSERT INTO mailbox_confirm_floors (mailbox_id, floor_ms) VALUES (?1, ?2)
         ON CONFLICT (mailbox_id) DO UPDATE SET floor_ms = excluded.floor_ms
         WHERE excluded.floor_ms > mailbox_confirm_floors.floor_ms",
        params![mailbox_id, confirm.floor_ms().to_be_bytes().as_slice()],
    )?;
    let evicted_up_to_ms = marks_in(&tx, confirm.mailbox_id())?.evicted_up_to_ms;
    let mut change = Change::default();
    for digest in confirm.digests().as_slice() {
        if let Some(len) = blob_len(&tx, confirm.mailbox_id(), digest.as_bytes())? {
            tx.execute(
                "DELETE FROM blobs WHERE mailbox_id = ?1 AND digest = ?2",
                params![mailbox_id, digest.as_bytes().as_slice()],
            )?;
            change.released_blob_bytes = change.released_blob_bytes.saturating_add(len);
        }
    }
    if let Some(expired_up_to) = confirm.horizon().expired_up_to() {
        change.removed_entries = changed_rows(tx.execute(
            "DELETE FROM mailbox_confirmed WHERE mailbox_id = ?1 AND confirm_ts_ms <= ?2",
            params![mailbox_id, expired_up_to.to_be_bytes().as_slice()],
        )?);
    }
    if enters_set(confirm, evicted_up_to_ms) {
        let confirm_ts = confirm.confirm_ts_ms().to_be_bytes();
        for digest in confirm.digests().as_slice() {
            change.added_entries += changed_rows(tx.execute(
                "INSERT OR IGNORE INTO mailbox_confirmed (mailbox_id, digest, confirm_ts_ms)
                 VALUES (?1, ?2, ?3)",
                params![
                    mailbox_id,
                    digest.as_bytes().as_slice(),
                    confirm_ts.as_slice()
                ],
            )?);
        }
    }
    let entries: i64 = tx.query_row(
        "SELECT COUNT(*) FROM mailbox_confirmed WHERE mailbox_id = ?1",
        [mailbox_id],
        |row| row.get(0),
    )?;
    let entries = u64::try_from(entries).map_err(|_| corrupt("a negative entry count"))?;
    let evict = entries_to_evict(entries, change.applied_to(mailbox_bytes), room);
    if evict > 0 {
        change.removed_entries += evict_oldest(&tx, mailbox_id, evict)?;
    }
    tx.commit()?;
    Ok(change)
}

/// Deletes the `evict` oldest entries of the set by `(confirm_ts, seq)` and
/// raises the eviction watermark to the newest time among them (it never goes
/// down). `evict` is at least 1 and at most the entries of the set.
fn evict_oldest(tx: &Transaction<'_>, mailbox_id: &[u8], evict: u64) -> Result<u64, StoreError> {
    let limit = i64::try_from(evict).unwrap_or(i64::MAX);
    let newest_evicted: Vec<u8> = tx.query_row(
        "SELECT confirm_ts_ms FROM mailbox_confirmed WHERE mailbox_id = ?1
         ORDER BY confirm_ts_ms, seq LIMIT 1 OFFSET ?2 - 1",
        params![mailbox_id, limit],
        |row| row.get(0),
    )?;
    let removed = tx.execute(
        "DELETE FROM mailbox_confirmed WHERE seq IN (
             SELECT seq FROM mailbox_confirmed WHERE mailbox_id = ?1
             ORDER BY confirm_ts_ms, seq LIMIT ?2)",
        params![mailbox_id, limit],
    )?;
    tx.execute(
        "UPDATE mailbox_confirm_floors SET evicted_up_to_ms = ?2
         WHERE mailbox_id = ?1 AND evicted_up_to_ms < ?2",
        params![mailbox_id, newest_evicted],
    )?;
    Ok(changed_rows(removed))
}

impl ConfirmState for SqliteMailboxStore {
    fn floor_ms(&self, mailbox_id: &MailboxId) -> Result<u64, StoreError> {
        floor_in(&lock(&self.inner).conn, mailbox_id)
    }

    fn is_confirmed(
        &self,
        mailbox_id: &MailboxId,
        digest: &BlobDigest,
        horizon: ConfirmHorizon,
    ) -> Result<bool, StoreError> {
        is_confirmed_in(
            &lock(&self.inner).conn,
            mailbox_id,
            digest.as_bytes(),
            horizon,
        )
    }

    fn apply(&self, confirm: &VerifiedConfirm<'_>) -> Result<(), StoreError> {
        let room = Room {
            byte_cap: self.mailbox_byte_cap,
            max_entries: u64::from(self.limits.max_blobs_per_mailbox),
        };
        let mut guard = lock(&self.inner);
        let SqliteInner {
            conn,
            total_bytes,
            mailbox_bytes,
            registered: _,
            commits: _,
        } = &mut *guard;
        let mailbox_id = confirm.mailbox_id();
        let before = mailbox_bytes.get(mailbox_id).copied().unwrap_or(0);
        if Plan::read(conn, confirm)?.changes_nothing() {
            return Ok(());
        }
        let change = write_confirm(conn, confirm, before, room)?;
        // After the commit: a confirm that failed or rolled back counts nothing.
        let after = change.applied_to(before);
        *total_bytes = change.applied_to(*total_bytes);
        update_mailbox_bytes(mailbox_bytes, mailbox_id, after);
        tracing::debug!(
            deleted_bytes = change.released_blob_bytes,
            entries_added = change.added_entries,
            entries_removed = change.removed_entries,
            "applied a mailbox confirm"
        );
        Ok(())
    }
}

/// Keeps the per-mailbox map to the mailboxes that hold something.
fn update_mailbox_bytes(map: &mut HashMap<MailboxId, u64>, mailbox_id: &MailboxId, bytes: u64) {
    if bytes == 0 {
        map.remove(mailbox_id);
    } else {
        map.insert(*mailbox_id, bytes);
    }
}

impl SqliteMailboxStore {
    /// How many `Immediate` transactions the mailbox store began on the
    /// calling thread (blob writes and confirms). Unit tests only: not a
    /// product API.
    #[cfg(test)]
    pub(crate) fn immediate_begins_on_this_thread() -> u64 {
        begin_probe::count()
    }

    /// Holds the store mutex until the returned guard is dropped, as a long
    /// commit would: every registry lookup, blob write and confirm waits.
    /// Unit tests only: not a product API.
    #[cfg(test)]
    pub(crate) fn hold_mutex_for_tests(&self) -> impl Drop + '_ {
        lock(&self.inner)
    }
}

/// The count of `Immediate` transactions begun, per thread, in the unit tests.
#[cfg(test)]
mod begin_probe {
    use std::cell::Cell;

    thread_local! {
        static BEGINS: Cell<u64> = const { Cell::new(0) };
    }

    pub(super) fn note() {
        BEGINS.with(|begins| begins.set(begins.get() + 1));
    }

    pub(super) fn count() -> u64 {
        BEGINS.with(Cell::get)
    }
}

/// Outside the unit tests nothing is counted.
#[cfg(not(test))]
mod begin_probe {
    pub(super) const fn note() {}
}

#[cfg(test)]
mod tests;
