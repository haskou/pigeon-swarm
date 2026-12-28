// SPDX-License-Identifier: AGPL-3.0-only
//! The optional retention of the history: its one persisted setting and the transaction of one
//! chunk of the prune (ADR 0028 section 2.10). The rule is `pigeon_core::history::retention`;
//! this module reads its facts and applies its verdict.
//!
//! The setting is the record `history.v1.retention`: format `0x01` and the number of rows to keep
//! as a `u32` big endian, 5 bytes. No record is off, and a value outside 100 to 100 000 is not a
//! value the writer writes: the reader refuses it, the getter reports it, and the prune treats it
//! as off.
//!
//! A chunk is one transaction that reads the setting, the counter, the open copies of the account
//! and the lowest row that an awaiting copy may still read back for a new seal, asks the verdict,
//! and only then deletes `[low, end)` and the pointers of its sent rows and writes the counter and
//! the total. The chunks of one run share only its time and the names of the queued copies that are
//! past sending at that time ([`PruneRun`]), which no send can change, so a send between two chunks
//! makes the next one skip. The match on the verdict lists every variant
//! (`wildcard_enum_match_arm` is denied on the function).

use pigeon_core::history::charge::{Usage, sent_row_bytes};
use pigeon_core::history::retention::{
    PRUNE_CHUNK_ROWS, PruneFacts, PruneRange, PruneVerdict, RetentionSetting, SkipReason,
    prune_verdict,
};
use pigeon_core::history::row_id::RowId;
use pigeon_core::record::RecordReader;
use pigeon_crypto::account::AccountId;

use super::counter::{self, Counter, layout, malformed};
use super::names::{self, RETENTION_NAME};
use super::window::Window;
use super::{MAX_PAGE_ROWS, pointer, read_window, record, total};
use crate::database::{Database, RawRecords, Transaction};
use crate::error::{HistoryError, StoreError};
use crate::outbox::{PruneRun, history_hold_in};

const _: () = assert!(PRUNE_CHUNK_ROWS == MAX_PAGE_ROWS as u64);

/// The only format byte of the setting record.
const FORMAT: u8 = 0x01;

/// The length of the setting record.
const LEN: usize = 1 + 4;

/// The value of `setting`.
fn encode(setting: RetentionSetting) -> [u8; LEN] {
    let mut value = [FORMAT; LEN];
    value[1..].copy_from_slice(&setting.rows().to_be_bytes());
    value
}

/// The setting a stored value holds.
///
/// # Errors
/// [`HistoryError::HistoryMalformed`] for another length or format byte and for a count outside
/// the range of [`RetentionSetting`].
fn decode(value: &[u8]) -> Result<RetentionSetting, StoreError> {
    let mut reader = RecordReader::open_exact(value, FORMAT, LEN).map_err(layout)?;
    let rows = reader.u32().map_err(layout)?;
    RetentionSetting::new(rows).map_err(|_| malformed())
}

fn read_setting(reader: &impl RawRecords) -> Result<Option<RetentionSetting>, StoreError> {
    reader
        .get(RETENTION_NAME)?
        .map(|stored| decode(&stored))
        .transpose()
}

/// The retention setting: `None` when retention is off.
///
/// # Errors
/// [`HistoryError::HistoryMalformed`] for a record the writer would not write (the prune treats
/// it as off, so the user sees the error and a new setting replaces it);
/// [`StoreError::BackendFault`] and the authentication errors of a row read.
pub fn retention(database: &Database) -> Result<Option<RetentionSetting>, StoreError> {
    read_setting(database)
}

/// Stores `setting` in the caller's transaction, or removes the record for `None` (retention
/// off). A malformed record is overwritten.
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of a row read or write.
pub fn set_retention(
    transaction: &Transaction<'_>,
    setting: Option<RetentionSetting>,
) -> Result<(), StoreError> {
    match setting {
        Some(setting) => RawRecords::put(transaction, RETENTION_NAME, &encode(setting)),
        None => RawRecords::delete(transaction, RETENTION_NAME).map(drop),
    }
}

/// What one chunk of the prune did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PruneStep {
    /// Retention is off, or its record is malformed: nothing is deleted.
    Off,
    /// The verdict was to delete nothing now.
    Skipped(SkipReason),
    /// The chunk deleted this many rows from the bottom of the conversation; ask again.
    Pruned {
        /// How many rows went.
        rows: u64,
    },
}

/// The setting a prune runs under: `None` for off and for a record the writer would not write.
fn active_setting(reader: &impl RawRecords) -> Result<Option<RetentionSetting>, StoreError> {
    match read_setting(reader) {
        Err(StoreError::History(HistoryError::HistoryMalformed)) => Ok(None),
        other => other,
    }
}

/// Runs one chunk of the prune of the conversation with `account` in the caller's transaction: at
/// most [`MAX_PAGE_ROWS`] rows. Every fact is read, and the verdict reached, before the first
/// write; a chunk that fails leaves the transaction to roll back whole. `run` is the one run all
/// the chunks belong to: it says which copies awaiting their acknowledgement may still be sealed
/// again (only those keep the row of their text and the rows after it) and carries what an earlier
/// chunk read of the queued copies.
///
/// # Errors
/// [`HistoryError::HistoryMalformed`] for a counter or total the writer would not write;
/// [`HistoryError::HistoryDamaged`] when the rows of the range are not exactly the ones the
/// counter says; [`StoreError::BackendFault`] and the authentication errors of a row read.
#[deny(clippy::wildcard_enum_match_arm)] // verdict enum: list every variant, no `_`
pub fn prune_chunk_in(
    transaction: &Transaction<'_>,
    account: &AccountId,
    run: &mut PruneRun,
) -> Result<PruneStep, StoreError> {
    let Some(setting) = active_setting(transaction)? else {
        return Ok(PruneStep::Off);
    };
    let rows = counter::read(transaction, account.as_bytes())?;
    let hold = history_hold_in(transaction, account, run)?;
    let facts = PruneFacts {
        low: rows.low(),
        next: rows.next(),
        floor: hold.floor,
        unfinished_copy: hold.unfinished_copy,
    };
    match prune_verdict(setting, facts) {
        PruneVerdict::Skip(reason) => Ok(PruneStep::Skipped(reason)),
        PruneVerdict::Prune(range) => delete_range(transaction, account, rows, range),
    }
}

/// Deletes the rows of `range`, the lowest of the conversation, and moves `low`, the counter and
/// the total down by them. The sums are computed from the rows and the new records are built
/// before the first write.
fn delete_range(
    transaction: &Transaction<'_>,
    account: &AccountId,
    conversation: Counter,
    range: PruneRange,
) -> Result<PruneStep, StoreError> {
    let window = Window {
        first: range.first(),
        end: range.end(),
    };
    let width = range.width();
    let removed = removed_rows(transaction, account, &window, conversation.read())?;
    let counter_after =
        conversation.without_rows_below(range.end(), removed.bytes, removed.unread)?;
    let profile = total::read(transaction, conversation.usage())?;
    let profile_after = Usage::new(
        profile.rows().checked_sub(width).ok_or_else(malformed)?,
        profile
            .value_bytes()
            .checked_sub(removed.bytes)
            .ok_or_else(malformed)?,
    );
    let deleted = transaction.delete_name_range(
        &names::message_name(account, window.first),
        &names::message_name(account, window.end),
    )?;
    if deleted as u64 != width {
        return Err(HistoryError::HistoryDamaged.into());
    }
    for id in &removed.sent_ids {
        pointer::remove(transaction, id)?;
    }
    counter::write(transaction, &counter_after)?;
    total::write(transaction, profile_after)?;
    Ok(PruneStep::Pruned { rows: width })
}

/// What the counters lose with the rows of a chunk.
struct RemovedRows {
    /// What the rows added to the value bytes of their scopes.
    bytes: u64,
    /// The rows that are not sent rows, from the first index not read yet on. A row that does not
    /// read counts as a received one, and the prune refuses a count that does not fit.
    unread: u64,
    /// The ids of the sent rows, whose pointers go too.
    sent_ids: Vec<RowId>,
}

/// What the counters lose with the rows of `window`, `read` being the first index not read yet:
/// each value, and for a sent row the pointer charged with it, at the size of the devices its
/// pointer names. A sent row with no pointer is damage, so the prune never gives back bytes it
/// cannot account for.
fn removed_rows(
    reader: &impl RawRecords,
    account: &AccountId,
    window: &Window,
    read: u64,
) -> Result<RemovedRows, StoreError> {
    let mut bytes = 0_u64;
    let mut unread = 0;
    let mut sent_ids = Vec::new();
    let rows = read_window(reader, account, window)?;
    for (index, (_, value)) in (window.first..window.end).zip(rows) {
        let mut counted = value.len() as u64;
        if let Some(id) = record::sent_id(&value) {
            let held = pointer::read(reader, &id)?.ok_or(HistoryError::HistoryDamaged)?;
            counted = sent_row_bytes(counted, u64::from(held.devices()));
            sent_ids.push(id);
        } else if index >= read {
            unread += 1;
        }
        bytes = bytes.checked_add(counted).ok_or_else(malformed)?;
    }
    Ok(RemovedRows {
        bytes,
        unread,
        sent_ids,
    })
}

#[cfg(test)]
mod tests;
