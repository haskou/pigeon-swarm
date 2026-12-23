// SPDX-License-Identifier: AGPL-3.0-only
//! What the outbox holds of one account against the deletion of its history rows: the facts that
//! the retention verdict (`pigeon_core::history::retention`) is asked with.
//!
//! A pending row and a queued row are copies that are not finished. A copy that was sealed again
//! and is past its age limit is the exception: it is not sent any more and reads no text back, so
//! it holds nothing, or a node that never lets the own mailbox run empty would keep rows the user
//! chose to delete. A copy awaiting its acknowledgement reads back the row at its history index
//! for a new seal, as long as it may still be sealed again (`OutboxSettings::may_seal_again`);
//! after that it holds no row either. The read is by the names of the account, by the values of
//! its queued copies of the re-sealed round, once in a run of the prune ([`PruneRun`]), and by the
//! 35-byte values of its awaiting rows, so its width is the caps of the account; it writes
//! nothing.

use std::collections::BTreeSet;

use pigeon_core::outbox::{
    inbox_read::{OwnMailboxes, QueuedAge, queued_age},
    settings::OutboxSettings,
    state::{CopyKind, Round},
};
use pigeon_crypto::account::AccountId;

use super::names::{NameRange, canonical_awaiting, canonical_queued, queued_identity};
use crate::database::RawRecords;
use crate::error::StoreError;

/// What the outbox holds of one account that stops a prune of its history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HistoryHold {
    /// A pending row or a queued row that may still go out exists, or a queued or awaiting row is
    /// not a record the writer writes (its history index cannot be read, so nothing may be assumed
    /// about the rows it needs).
    pub(crate) unfinished_copy: bool,
    /// The lowest history index of a canonical awaiting row of the account whose copy may still be
    /// sealed again.
    pub(crate) floor: Option<u64>,
}

/// One run of the prune over its chunks: the age limit and the one time that say which copies may
/// still go out or be sealed again, and the queued copies found past sending. The time is fixed, so
/// such a copy stays one for the whole run and its value, a whole sealed message, is not read again
/// in the next chunk.
#[derive(Debug)]
pub struct PruneRun {
    settings: OutboxSettings,
    now: u64,
    past_sending: BTreeSet<String>,
}

impl PruneRun {
    /// A run at `now` (unix seconds) under the age limit of `settings`.
    #[must_use]
    pub const fn new(settings: OutboxSettings, now: u64) -> Self {
        Self {
            settings,
            now,
            past_sending: BTreeSet::new(),
        }
    }
}

/// The hold of `account` in `run`, read through `reader`: a transaction, so the facts are the ones
/// of the chunk that asks.
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub(crate) fn history_hold_in(
    reader: &impl RawRecords,
    account: &AccountId,
    run: &mut PruneRun,
) -> Result<HistoryHold, StoreError> {
    let pending = NameRange::pending_account(account);
    let mut unfinished_copy = !reader.names_with_prefix(&pending.first)?.is_empty()
        || holds_a_copy_to_send(reader, account, run)?;
    let awaiting = NameRange::awaiting_of_account(account);
    let mut floor: Option<u64> = None;
    for (name, value) in reader.read_name_range(&awaiting.first, &awaiting.end)? {
        match canonical_awaiting(&name, &value) {
            Some((_, record)) => {
                if !run
                    .settings
                    .may_seal_again(record.round(), record.sent_at(), run.now)
                {
                    continue;
                }
                let index = record.attempt().history_index();
                floor = Some(floor.map_or(index, |lowest| lowest.min(index)));
            }
            None => unfinished_copy = true,
        }
    }
    Ok(HistoryHold {
        unfinished_copy,
        floor,
    })
}

/// Whether a queued row of `account` may still go out in `run`, or is not a copy the writer writes.
/// Only a copy of the re-sealed round can be past sending and still queued, so the value of a row
/// is read only when its name carries that round and the run did not read it before.
fn holds_a_copy_to_send(
    reader: &impl RawRecords,
    account: &AccountId,
    run: &mut PruneRun,
) -> Result<bool, StoreError> {
    let queued = NameRange::queued_account(account);
    for name in reader.names_with_prefix(&queued.first)? {
        if run.past_sending.contains(&name) {
            continue;
        }
        let again = queued_identity(&name)
            .is_some_and(|row| row.kind == Some(CopyKind::Message(Round::Reseal)));
        if !again {
            return Ok(true);
        }
        let copy = reader
            .get(&name)?
            .and_then(|value| canonical_queued(&name, &value));
        let Some((_, copy)) = copy else {
            return Ok(true);
        };
        let kind = copy.attempt().kind();
        let age = queued_age(
            &run.settings,
            kind,
            copy.enqueued_at(),
            run.now,
            &OwnMailboxes::unread(),
        );
        if age != QueuedAge::WaitsForInbox {
            return Ok(true);
        }
        run.past_sending.insert(name);
    }
    Ok(false)
}

#[cfg(test)]
mod tests;
