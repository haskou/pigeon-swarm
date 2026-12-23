// SPDX-License-Identifier: AGPL-3.0-only
//! What the outbox holds of one account against the deletion of its history rows: the facts that
//! the retention verdict (`pigeon_core::history::retention`) is asked with.
//!
//! A queued or pending row is a copy that is not finished, and a copy awaiting its acknowledgement
//! reads back the row at its history index for a new seal, as long as it may still be sealed again
//! (`OutboxSettings::may_seal_again`): after that it holds no row, or a node that never lets the
//! copy end would keep rows the user chose to delete. The read is by the names of the account
//! and by the 35-byte values of its awaiting rows, so its width is the awaiting cap of the
//! account; it writes nothing.

use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_crypto::account::AccountId;

use super::names::{NameRange, canonical_awaiting};
use crate::database::RawRecords;
use crate::error::StoreError;

/// What the outbox holds of one account that stops a prune of its history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HistoryHold {
    /// A queued or pending row exists, or an awaiting row is not a record the writer writes (its
    /// history index cannot be read, so nothing may be assumed about the rows it needs).
    pub(crate) unfinished_copy: bool,
    /// The lowest history index of a canonical awaiting row of the account whose copy may still be
    /// sealed again.
    pub(crate) floor: Option<u64>,
}

/// The hold of `account` at `now` (unix seconds) under the age limit of `settings`, read through
/// `reader`: a transaction, so the facts are the ones of the chunk that asks.
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub(crate) fn history_hold_in(
    reader: &impl RawRecords,
    account: &AccountId,
    settings: &OutboxSettings,
    now: u64,
) -> Result<HistoryHold, StoreError> {
    let queued = NameRange::queued_account(account);
    let pending = NameRange::pending_account(account);
    let mut unfinished_copy = !reader.names_with_prefix(&queued.first)?.is_empty()
        || !reader.names_with_prefix(&pending.first)?.is_empty();
    let awaiting = NameRange::awaiting_of_account(account);
    let mut floor: Option<u64> = None;
    for (name, value) in reader.read_name_range(&awaiting.first, &awaiting.end)? {
        match canonical_awaiting(&name, &value) {
            Some((_, record)) => {
                if !settings.may_seal_again(record.round(), record.sent_at(), now) {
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

#[cfg(test)]
mod tests;
