// SPDX-License-Identifier: AGPL-3.0-only
//! The pruning of the finished records: by retention, by cap and for a record that is not
//! canonical. A finished record is status only, so pruning loses no message; a queued copy and a
//! copy awaiting its acknowledgement are never pruned (the table allows a prune of a terminal
//! state only).

use pigeon_core::outbox::{
    settings::OutboxSettings,
    state::{Trigger, transition},
};

use super::names::{NameRange, TERMINAL_PREFIX, name_ends_with_id};
use super::terminal::TerminalRecord;
use crate::database::{RawRecords, Transaction};
use crate::error::{OutboxError, StoreError};

/// Prunes the finished records, only when there are more than the cap.
pub(super) fn prune_over_cap(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    now: u64,
) -> Result<(), StoreError> {
    let names = RawRecords::names_with_prefix(transaction, TERMINAL_PREFIX)?;
    if names.len() > settings.terminal_total() as usize {
        prune_terminal_in(transaction, settings, now)?;
    }
    Ok(())
}

/// Removes the finished records that are past their retention, that are not
/// canonical, and the oldest finished ones beyond the cap, in the caller's
/// transaction. Returns how many were removed. Pruning loses no message: a
/// finished record is status only.
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub fn prune_terminal_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    now: u64,
) -> Result<usize, StoreError> {
    let range = NameRange::all_terminal();
    let mut remaining = Vec::new();
    let mut doomed = Vec::new();
    for (name, value) in RawRecords::read_name_range(transaction, &range.first, &range.end)? {
        match TerminalRecord::decode(&value).filter(|record| name_ends_with_id(&name, record.id()))
        {
            Some(record) if !is_past_retention(&record, settings, now) => {
                remaining.push((record.finished_at(), name, record.state()));
            }
            Some(_) | None => doomed.push(name),
        }
    }
    remaining.sort_by(|left, right| (left.0, &left.1).cmp(&(right.0, &right.1)));
    let surplus = remaining
        .len()
        .saturating_sub(settings.terminal_total() as usize);
    for (_, name, state) in remaining.drain(..surplus) {
        // The table decides that a finished record may be pruned.
        transition(Some(state), Trigger::Pruned).map_err(OutboxError::from)?;
        doomed.push(name);
    }
    for name in &doomed {
        RawRecords::delete(transaction, name)?;
    }
    Ok(doomed.len())
}

/// Whether the record finished earlier than its retention before `now`.
fn is_past_retention(record: &TerminalRecord, settings: &OutboxSettings, now: u64) -> bool {
    record
        .finished_at()
        .saturating_add(settings.terminal_retention().as_secs())
        <= now
}
