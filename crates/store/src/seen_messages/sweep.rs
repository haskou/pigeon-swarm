// SPDX-License-Identifier: AGPL-3.0-only
//! The expiry sweep of the set of seen message ids (ADR 0021 section 2.6.2, "Seen message ids
//! (receiver)"): an entry whose first-seen time plus the lifetime of `pigeon_core::seen_messages`
//! is not after `now` is deleted. An entry first seen in the future is kept.
//!
//! One transaction lists the expired entries (it looks at no more rows than the set may hold and
//! deletes any row that is not exactly what this module writes), then each chunk of at most
//! [`SWEEP_CHUNK`] entries has a transaction of its own that reads its values again, deletes only
//! the ones that are still expired and takes them off the counts. An entry that an insert or a
//! settle changed since the listing is therefore never deleted by a stale verdict. The sweep
//! touches no other record: the chat history is pruned apart from this set.

use pigeon_core::outbox::MessageId;
use pigeon_core::seen_messages::{SWEEP_CHUNK, TOTAL_CAP, is_expired};

use super::counters;
use super::names::{self, AccountBytes, Form};
use super::{record, scan_forms_in};
use crate::database::{Database, RawRecords, Transaction, range_of_prefix};
use crate::error::StoreError;

/// What one sweep did, in counts only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SweepReport {
    /// The entries deleted.
    pub deleted: usize,
    /// The chunks that were run, each in its own transaction.
    pub chunks: usize,
    /// The most entries one chunk was asked to delete.
    pub largest_chunk: usize,
}

/// An entry the listing found expired.
struct Expired {
    form: Form,
    account: AccountBytes,
    id: MessageId,
}

/// Deletes every entry that expired by `now` (unix seconds, from the injected clock).
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row read; the chunks that were
/// deleted before the error stay deleted.
pub fn sweep(database: &Database, now: u64) -> Result<SweepReport, StoreError> {
    let expired = database.transaction(|transaction| list_expired_in(transaction, now))?;
    let mut report = SweepReport::default();
    for chunk in expired.chunks(SWEEP_CHUNK) {
        report.deleted +=
            database.transaction(|transaction| delete_chunk_in(transaction, chunk, now))?;
        report.chunks += 1;
        report.largest_chunk = report.largest_chunk.max(chunk.len());
    }
    Ok(report)
}

/// The expired entries among the first [`TOTAL_CAP`] rows, shown rows before owed ones. A
/// malformed row met on the way is deleted, and the counts are rebuilt when one was.
fn list_expired_in(transaction: &Transaction<'_>, now: u64) -> Result<Vec<Expired>, StoreError> {
    let mut expired = Vec::new();
    let scanned = scan_forms_in(transaction, |form| range_of_prefix(names::prefix_of(form)))?;
    for row in scanned.rows.into_iter().take(TOTAL_CAP) {
        if is_expired(row.first_seen, now) {
            expired.push(Expired {
                form: row.form,
                account: row.account,
                id: row.id,
            });
        }
    }
    if scanned.removed > 0 {
        counters::rebuild_in(transaction)?;
    }
    Ok(expired)
}

/// Deletes the entries of `chunk` that are still expired at `now`, reading each value again, and
/// takes the deleted ones off the counts. Returns how many were deleted.
fn delete_chunk_in(
    transaction: &Transaction<'_>,
    chunk: &[Expired],
    now: u64,
) -> Result<usize, StoreError> {
    let mut removed: Vec<(AccountBytes, usize)> = Vec::new();
    for entry in chunk {
        let name = names::entry_name(entry.form, &entry.account, &entry.id);
        let Some(value) = RawRecords::get(transaction, &name)? else {
            continue;
        };
        let first_seen = match entry.form {
            Form::Shown => record::decode_shown(&value),
            Form::Owed => record::decode_owed(&value).map(|owed| owed.first_seen()),
        };
        // A value that is no longer a valid entry is deleted with the rest: it is no entry.
        if first_seen.is_ok_and(|first_seen| !is_expired(first_seen, now)) {
            continue;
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
    counters::forget_in(transaction, &removed)?;
    Ok(removed.iter().map(|(_, count)| count).sum())
}

#[cfg(test)]
mod tests;
