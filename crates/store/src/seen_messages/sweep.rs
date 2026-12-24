// SPDX-License-Identifier: AGPL-3.0-only
//! The expiry sweep of the set of seen message ids (ADR 0021 section 2.6.2, "Seen message ids
//! (receiver)"): an entry whose first-seen time plus the lifetime of `pigeon_core::seen_messages`
//! is not after `now` is deleted, and raises the floor to its sender time. An entry first seen in
//! the future is kept.
//!
//! The first transaction repairs the marks (`watermark.rs`): a floor or a watermark that does not
//! read back is rewritten as the repaired mark of the clock, never deleted, so no damaged mark
//! stops the expiry. The next lists the expired entries (it looks at no more rows than the set may
//! hold and deletes any row that is not exactly what this module writes; the floor is raised to
//! the repaired mark when it deleted an entry that was malformed, because the id it held may have
//! been shown), then each chunk of at most
//! [`SWEEP_CHUNK`] entries has a transaction of its own that reads its values again, deletes only
//! the ones that are still expired, raises the floor and takes them off the counts. An entry that
//! an insert or a settle changed since the listing is therefore never deleted by a stale verdict.
//! The watermarks follow: a listing of what the floor, as it stands then, folds and covers
//! (`watermark.rs`), and chunks that delete them the same way. The sweep touches no other record:
//! the chat history is pruned apart from this set.

use pigeon_core::outbox::MessageId;
use pigeon_core::seen_messages::{SWEEP_CHUNK, TOTAL_CAP, is_expired};
use pigeon_core::time::seconds_of;

use super::counters;
use super::names::{self, AccountBytes, Form};
use super::{record, scan::scan_forms_in, watermark};
use crate::database::{Database, RawRecords, Transaction, range_of_prefix};
use crate::error::StoreError;

/// What one sweep did, in counts only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SweepReport {
    /// The entries deleted.
    pub deleted: usize,
    /// The watermarks deleted: the ones the floor covers after the folds of the sweep.
    pub marks_deleted: usize,
    /// The chunks that were run, each in its own transaction.
    pub chunks: usize,
    /// The most entries one chunk was asked to delete.
    pub largest_chunk: usize,
    /// The caller ended the sweep before its last chunk ([`sweep_while`]): the rest is still there.
    pub stopped: bool,
}

/// An entry the listing found expired.
struct Expired {
    form: Form,
    account: AccountBytes,
    id: MessageId,
}

/// Deletes every entry that expired by `now_ms` (unix milliseconds, from the injected clock; an
/// entry's first-seen time is in seconds), raises the floor over them, folds the watermarks of the
/// age of an entry into it and deletes the watermarks it covers.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row read; the chunks that were
/// deleted before the error stay deleted.
pub fn sweep(database: &Database, now_ms: u64) -> Result<SweepReport, StoreError> {
    sweep_while(database, now_ms, || true)
}

/// [`sweep`] for a caller that may have to end it: `goes_on` is asked before each chunk and before
/// the listing of the watermarks, and at the first `false` the sweep ends with
/// [`SweepReport::stopped`]. Every chunk is a transaction of its own, so what was deleted stays
/// deleted and the next sweep finds the rest.
///
/// # Errors
///
/// As [`sweep`].
pub fn sweep_while(
    database: &Database,
    now_ms: u64,
    goes_on: impl Fn() -> bool,
) -> Result<SweepReport, StoreError> {
    let mut report = SweepReport::default();
    report.stopped = !delete_while(database, now_ms, goes_on, &mut report)?;
    Ok(report)
}

/// The walk of [`sweep_while`], counted in `report`. Returns whether it came to its end.
fn delete_while(
    database: &Database,
    now_ms: u64,
    goes_on: impl Fn() -> bool,
    report: &mut SweepReport,
) -> Result<bool, StoreError> {
    // Before anything is read through the marks: a floor or a watermark that does not read back
    // is rewritten, so a damaged mark cannot stop the expiry that follows.
    database.transaction(|transaction| watermark::repair_in(transaction, now_ms))?;
    let expired = database.transaction(|transaction| list_expired_in(transaction, now_ms))?;
    for chunk in expired.chunks(SWEEP_CHUNK) {
        if !goes_on() {
            return Ok(false);
        }
        report.deleted +=
            database.transaction(|transaction| delete_chunk_in(transaction, chunk, now_ms))?;
        report.chunks += 1;
        report.largest_chunk = report.largest_chunk.max(chunk.len());
    }
    if !goes_on() {
        return Ok(false);
    }
    // Listed after the expiry, so a floor that the expired entries just raised covers watermarks
    // in this sweep.
    let plan = database.transaction(|transaction| watermark::plan_in(transaction, now_ms))?;
    for chunk in plan.prune.chunks(SWEEP_CHUNK) {
        if !goes_on() {
            return Ok(false);
        }
        report.marks_deleted += database.transaction(|transaction| {
            watermark::apply_chunk_in(transaction, chunk, plan.floor_ms)
        })?;
        report.chunks += 1;
        report.largest_chunk = report.largest_chunk.max(chunk.len());
    }
    Ok(true)
}

/// The expired entries among the first [`TOTAL_CAP`] rows, shown rows before owed ones. A
/// malformed row met on the way is deleted, and the counts are rebuilt when one was.
fn list_expired_in(transaction: &Transaction<'_>, now_ms: u64) -> Result<Vec<Expired>, StoreError> {
    let now = seconds_of(now_ms);
    let mut expired = Vec::new();
    let scanned = scan_forms_in(transaction, |form| range_of_prefix(names::prefix_of(form)))?;
    watermark::lost_in(transaction, scanned.lost, now_ms)?;
    for row in scanned.rows.into_iter().take(TOTAL_CAP) {
        if is_expired(row.times.first_seen, now) {
            expired.push(Expired {
                form: row.form,
                account: row.account,
                id: row.id,
            });
        }
    }
    if scanned.removed > 0 {
        counters::rebuild_in(transaction, now_ms)?;
    }
    Ok(expired)
}

/// Deletes the entries of `chunk` that are still expired at `now`, reading each value again, raises
/// the floor to the largest sender time among them and takes the deleted ones off the counts.
/// Returns how many were deleted.
fn delete_chunk_in(
    transaction: &Transaction<'_>,
    chunk: &[Expired],
    now_ms: u64,
) -> Result<usize, StoreError> {
    let now = seconds_of(now_ms);
    let mut removed: Vec<(AccountBytes, usize)> = Vec::new();
    let mut latest_sender_time = None;
    let mut lost = 0;
    for entry in chunk {
        let name = names::entry_name(entry.form, &entry.account, &entry.id);
        let Some(value) = RawRecords::get(transaction, &name)? else {
            continue;
        };
        let times = match entry.form {
            Form::Shown => record::decode_shown(&value),
            Form::Owed => record::decode_owed(&value).map(|owed| owed.times()),
        };
        // A value that is no longer a valid entry is deleted with the rest: it is no entry, and
        // the id it held may have been shown.
        if times
            .as_ref()
            .is_ok_and(|times| !is_expired(times.first_seen, now))
        {
            continue;
        }
        match times {
            Ok(times) => latest_sender_time = latest_sender_time.max(Some(times.sender_time_ms)),
            Err(_) => lost += 1,
        }
        RawRecords::delete(transaction, &name)?;
        match removed
            .iter_mut()
            .find(|(account, _)| *account == entry.account)
        {
            Some((_, count)) => *count += 1,
            None => removed.push((entry.account, 1)),
        }
    }
    if let Some(sender_time_ms) = latest_sender_time {
        watermark::raise_floor_in(transaction, sender_time_ms)?;
    }
    watermark::lost_in(transaction, lost, now_ms)?;
    counters::forget_in(transaction, &removed, now_ms)?;
    Ok(removed.iter().map(|(_, count)| count).sum())
}

#[cfg(test)]
mod tests;
