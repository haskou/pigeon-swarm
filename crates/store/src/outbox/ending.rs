// SPDX-License-Identifier: AGPL-3.0-only
//! How a queued copy ends, and how the finished records are kept: the state
//! of a copy, its finish, the range drops of a revocation and of a seal, and
//! the pruning of the finished records.
//!
//! Every move is the one the table of `pigeon_core::outbox::state` allows:
//! [`finish_in`] and the drops delete the queued row and write the finished
//! record in the caller's transaction, and nothing writes a queued row from a
//! finished one. A drop lists the queued names of its range, deletes the range
//! and writes one finished record per canonical name; a name that is not
//! canonical is deleted with no record. A drop removes the blob in the same
//! transaction, so the ciphertext of a revoked device is not kept at rest, and
//! a full outbox never blocks a drop.

use pigeon_core::outbox::{
    MessageId,
    settings::OutboxSettings,
    state::{DeliveryState, DropReason, Trigger, transition},
};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::session::record::{SessionRecordAddress, SessionRecordKeyPrefix};

use super::address_rows::{AddressRows, read_address_rows};
use super::copy::QueuedCopy;
use super::names::{NameRange, TERMINAL_PREFIX, name_ends_with_id, queued_identity, terminal_name};
use super::terminal::TerminalRecord;
use crate::database::{Database, RawRecords, Transaction};
use crate::error::{OutboxError, StoreError};

/// The finished record of copy `id` of `address` as `reader` sees it.
pub(super) fn read_terminal(
    reader: &impl RawRecords,
    address: &SessionRecordAddress,
    id: &MessageId,
) -> Result<Option<TerminalRecord>, StoreError> {
    read_terminal_value(reader, &terminal_name(address, id), id)
}

/// The finished record stored under `name`, which must be the canonical one of
/// copy `id`: `None` for no row, an error for a row that is not that record.
pub(super) fn read_terminal_value(
    reader: &impl RawRecords,
    name: &str,
    id: &MessageId,
) -> Result<Option<TerminalRecord>, StoreError> {
    let Some(value) = reader.get(name)? else {
        return Ok(None);
    };
    TerminalRecord::decode(&value)
        .filter(|record| record.id() == id)
        .map(Some)
        .ok_or_else(|| OutboxError::RecordMalformed.into())
}

/// The state of copy `id` of `address` as `reader` sees it: queued while a
/// row of `rows` (the queued names of `address`) has its id, at any sequence,
/// else the state of its finished record, else `None`.
pub(super) fn state_of(
    reader: &impl RawRecords,
    rows: &AddressRows,
    address: &SessionRecordAddress,
    id: &MessageId,
) -> Result<Option<DeliveryState>, StoreError> {
    if rows.name_of(id).is_some() {
        return Ok(Some(DeliveryState::Queued));
    }
    Ok(read_terminal(reader, address, id)?.map(|record| record.state()))
}

/// The finished record of copy `id` of `address`, or `None`.
///
/// # Errors
/// [`OutboxError::RecordMalformed`] for a row of that name that is not the
/// canonical finished record of it; [`StoreError::BackendFault`] and the
/// authentication errors of the store.
pub fn terminal_record(
    database: &Database,
    address: &SessionRecordAddress,
    id: &MessageId,
) -> Result<Option<TerminalRecord>, StoreError> {
    read_terminal(database, address, id)
}

/// The terminal state `trigger` ends a queued copy in, per the table.
fn ending_of(trigger: Trigger) -> Result<DeliveryState, StoreError> {
    transition(Some(DeliveryState::Queued), trigger)
        .map_err(OutboxError::from)?
        .filter(|next| next.is_terminal())
        .ok_or_else(|| OutboxError::NotAnEnding.into())
}

/// Ends the queued copy `id` of `address` with `trigger` at `now`: one
/// transaction step that deletes the queued row and writes the finished
/// record, then prunes the finished records when they are over their cap (the
/// retention is applied only by [`prune_terminal_in`]).
///
/// # Errors
/// [`OutboxError::Transition`] when the copy is not queued (never queued, or
/// already finished); [`OutboxError::NotAnEnding`] for a trigger that does not
/// end a copy; [`StoreError::BackendFault`] and the authentication errors of
/// the store.
pub fn finish_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    address: &SessionRecordAddress,
    id: &MessageId,
    trigger: Trigger,
    now: u64,
) -> Result<(), StoreError> {
    let rows = read_address_rows(transaction, address)?;
    let held = state_of(transaction, &rows, address, id)?;
    let next = transition(held, trigger).map_err(OutboxError::from)?;
    let ending = next
        .filter(|state| state.is_terminal())
        .ok_or(OutboxError::NotAnEnding)?;
    // The table only ends a queued copy, so its name is in `rows`.
    if let Some(name) = rows.name_of(id) {
        RawRecords::delete(transaction, name)?;
    }
    write_terminal(transaction, &terminal_name(address, id), id, ending, now)?;
    prune_over_cap(transaction, settings, now)
}

/// Drops every queued copy of exactly `address`, for `reason`, in the caller's
/// transaction. Returns how many rows were removed.
///
/// # Errors
/// As [`finish_in`], for the trigger of `reason`.
pub fn drop_address_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    address: &SessionRecordAddress,
    reason: DropReason,
    now: u64,
) -> Result<usize, StoreError> {
    drop_range(
        transaction,
        settings,
        &NameRange::queued_address(address),
        reason,
        now,
    )
}

/// Drops every queued copy of one device key under any device id (one key can
/// hold rows under two ids), for `reason`: the revocation of a key. Returns
/// how many rows were removed.
///
/// # Errors
/// As [`drop_address_in`].
pub fn drop_key_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    prefix: &SessionRecordKeyPrefix,
    reason: DropReason,
    now: u64,
) -> Result<usize, StoreError> {
    drop_range(
        transaction,
        settings,
        &NameRange::queued_key(prefix),
        reason,
        now,
    )
}

/// Drops every queued copy of every device of `account`, for `reason`, in the
/// caller's transaction, which it never opens: the store side of a seal and of
/// a contact that is gone. Returns how many rows were removed.
///
/// # Errors
/// As [`drop_address_in`].
pub fn drop_queued_for_account(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    account: &AccountId,
    reason: DropReason,
    now: u64,
) -> Result<usize, StoreError> {
    drop_range(
        transaction,
        settings,
        &NameRange::queued_account(account),
        reason,
        now,
    )
}

/// Ends as `Failed(Expired)` every queued copy of every device of `account` that is past the age
/// limit at `now`, in the caller's transaction, whatever the address holds today: the active
/// holder, a pinned key, a key no list names. It reads at most one account's share of the queue
/// (`per_account` rows) and needs no node. Returns how many copies it ended. A name or value that
/// is not canonical, or a value that is not the copy its name says, is left for the reader of its
/// address to delete.
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub fn expire_account_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    account: &AccountId,
    now: u64,
) -> Result<usize, StoreError> {
    let ending = ending_of(Trigger::AgeLimit)?;
    let range = NameRange::queued_account(account);
    let rows = RawRecords::read_name_range(transaction, &range.first, &range.end)?;
    let mut expired = 0;
    for (name, value) in rows.into_iter().take(settings.per_account() as usize) {
        let Some(identity) = queued_identity(&name) else {
            continue;
        };
        // The value must say what its name says, as every other reader of a queued row checks.
        let past_limit = QueuedCopy::decode(&value).is_some_and(|copy| {
            copy.id() == &identity.id
                && copy.sequence() == identity.sequence
                && settings.is_expired(copy.enqueued_at(), now)
        });
        if !past_limit {
            continue;
        }
        RawRecords::delete(transaction, &name)?;
        write_terminal(
            transaction,
            &identity.terminal_name,
            &identity.id,
            ending,
            now,
        )?;
        expired += 1;
    }
    prune_over_cap(transaction, settings, now)?;
    Ok(expired)
}

/// The drop of every queued name in `range`: the trigger is checked first, so a
/// reason the table does not know writes nothing.
fn drop_range(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    range: &NameRange,
    reason: DropReason,
    now: u64,
) -> Result<usize, StoreError> {
    let ending = ending_of(Trigger::Dropped(reason))?;
    let names = RawRecords::names_with_prefix(transaction, &range.first)?;
    let removed = transaction.delete_name_range(&range.first, &range.end)?;
    for name in &names {
        if let Some(identity) = queued_identity(name) {
            write_terminal(
                transaction,
                &identity.terminal_name,
                &identity.id,
                ending,
                now,
            )?;
        }
    }
    prune_over_cap(transaction, settings, now)?;
    Ok(removed)
}

/// Writes the finished record `name` for `id`.
fn write_terminal(
    transaction: &Transaction<'_>,
    name: &str,
    id: &MessageId,
    state: DeliveryState,
    now: u64,
) -> Result<(), StoreError> {
    let value = TerminalRecord::new(*id, state, now)
        .encode()
        .ok_or(OutboxError::NotAnEnding)?;
    RawRecords::put(transaction, name, &value)
}

/// Prunes the finished records, only when there are more than the cap.
fn prune_over_cap(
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

/// The state of copy `id` of `address` as the database holds it now: queued,
/// the state of its finished record, or `None` for no copy.
///
/// # Errors
/// As [`terminal_record`].
pub fn delivery_state(
    database: &Database,
    address: &SessionRecordAddress,
    id: &MessageId,
) -> Result<Option<DeliveryState>, StoreError> {
    let rows = read_address_rows(database, address)?;
    state_of(database, &rows, address, id)
}
