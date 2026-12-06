// SPDX-License-Identifier: AGPL-3.0-only
//! How a queued copy ends, and how the finished records are kept: the state
//! of a copy, its moves, the acknowledgement of a copy awaiting it, the range
//! drops of a revocation and of a seal, and the pruning of the finished
//! records.
//!
//! Every move is the one the table of `pigeon_core::outbox::state` allows:
//! [`finish_in`] and the drops delete the queued row and write the finished
//! record (or, for a message copy a node took, the awaiting record) in the
//! caller's transaction, and nothing writes a queued row from a finished or an
//! awaiting one. A drop lists the queued names of its range, deletes the range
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
use super::awaiting::AwaitingRecord;
use super::copy::QueuedCopy;
use super::names::{
    NameRange, TERMINAL_PREFIX, awaiting_name, name_ends_with_id, queued_identity, queued_name,
    terminal_name,
};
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

/// The awaiting record stored under `name`, which must be the canonical one of
/// copy `id`: `None` for no row, an error for a row that is not that record.
pub(super) fn read_awaiting_value(
    reader: &impl RawRecords,
    name: &str,
    id: &MessageId,
) -> Result<Option<AwaitingRecord>, StoreError> {
    let Some(value) = reader.get(name)? else {
        return Ok(None);
    };
    AwaitingRecord::decode(&value)
        .filter(|record| record.id() == id)
        .map(Some)
        .ok_or_else(|| OutboxError::RecordMalformed.into())
}

/// The queued copy stored under the canonical queued name `name`, which must
/// say what the name says; an error for a value that does not.
pub(super) fn read_queued_value(
    reader: &impl RawRecords,
    address: &SessionRecordAddress,
    name: &str,
) -> Result<QueuedCopy, StoreError> {
    reader
        .get(name)?
        .and_then(|value| QueuedCopy::decode(&value))
        .filter(|copy| queued_name(address, copy.sequence(), copy.id()) == name)
        .ok_or_else(|| OutboxError::RecordMalformed.into())
}

/// What the store holds for one copy of one address: at most one of the three.
pub(super) enum Held {
    /// The canonical queued row: its name and its copy.
    Queued { name: String, copy: QueuedCopy },
    /// The record of a message copy a node took, awaiting its acknowledgement;
    /// read and checked canonical, its fields are not needed by a move.
    Awaiting,
    /// The finished record.
    Finished(TerminalRecord),
}

impl Held {
    /// The state of the table this row stands for.
    fn state(&self) -> DeliveryState {
        match self {
            Self::Queued { copy, .. } => DeliveryState::Queued(copy.attempt().kind()),
            Self::Awaiting => DeliveryState::AwaitingAck,
            Self::Finished(record) => record.state(),
        }
    }
}

/// What `reader` holds for copy `id` of `address`: the queued row while a row
/// of `rows` (the queued names of `address`) has its id, at any sequence, else
/// its awaiting record, else its finished record, else `None`.
///
/// # Errors
/// [`OutboxError::RecordMalformed`] for a row of the copy that is not its
/// canonical value; [`StoreError::BackendFault`] and the authentication errors
/// of the store.
pub(super) fn held_copy(
    reader: &impl RawRecords,
    rows: &AddressRows,
    address: &SessionRecordAddress,
    id: &MessageId,
) -> Result<Option<Held>, StoreError> {
    if let Some(name) = rows.name_of(id) {
        let copy = read_queued_value(reader, address, name)?;
        return Ok(Some(Held::Queued {
            name: name.to_owned(),
            copy,
        }));
    }
    if read_awaiting_value(reader, &awaiting_name(address, id), id)?.is_some() {
        return Ok(Some(Held::Awaiting));
    }
    Ok(read_terminal(reader, address, id)?.map(Held::Finished))
}

/// The state of copy `id` of `address` as `reader` sees it ([`held_copy`]).
pub(super) fn state_of(
    reader: &impl RawRecords,
    rows: &AddressRows,
    address: &SessionRecordAddress,
    id: &MessageId,
) -> Result<Option<DeliveryState>, StoreError> {
    Ok(held_copy(reader, rows, address, id)?.map(|held| held.state()))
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

/// The awaiting record of copy `id` of `address`, or `None`.
///
/// # Errors
/// [`OutboxError::RecordMalformed`] for a row of that name that is not the
/// canonical awaiting record of it; [`StoreError::BackendFault`] and the
/// authentication errors of the store.
pub fn awaiting_record(
    database: &Database,
    address: &SessionRecordAddress,
    id: &MessageId,
) -> Result<Option<AwaitingRecord>, StoreError> {
    read_awaiting_value(database, &awaiting_name(address, id), id)
}

/// The terminal state `trigger` ends a queued copy of either kind in, per the
/// table: a range drop reads names only, never the kind of a copy.
fn ending_of(trigger: Trigger) -> Result<DeliveryState, StoreError> {
    trigger
        .ends_any_queued()
        .ok_or_else(|| OutboxError::NotAnEnding.into())
}

/// Moves copy `id` of `address` by `trigger` at `now`, in one transaction step.
/// A move to a terminal state deletes the queued or awaiting row and writes the
/// finished record, then prunes the finished records when they are over their
/// cap (the retention is applied only by [`prune_terminal_in`]); a node that
/// took a message copy replaces its queued row by its awaiting record.
///
/// # Errors
/// [`OutboxError::Transition`] when the table has no such move for the copy
/// (never queued, already finished, not awaiting an acknowledgement);
/// [`OutboxError::NotAnEnding`] for a trigger that moves nothing;
/// [`OutboxError::RecordMalformed`] for a row of the copy that is not
/// canonical; [`StoreError::BackendFault`] and the authentication errors of
/// the store.
#[deny(clippy::wildcard_enum_match_arm)]
pub fn finish_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    address: &SessionRecordAddress,
    id: &MessageId,
    trigger: Trigger,
    now: u64,
) -> Result<(), StoreError> {
    let rows = read_address_rows(transaction, address)?;
    let held = held_copy(transaction, &rows, address, id)?;
    let next = transition(held.as_ref().map(Held::state), trigger).map_err(OutboxError::from)?;
    // A seal (no copy yet) and a prune (no state after) are not this move.
    let (Some(held), Some(next)) = (held, next) else {
        return Err(OutboxError::NotAnEnding.into());
    };
    match next {
        // A retry keeps the copy queued: nothing to write.
        DeliveryState::Queued(_) => Err(OutboxError::NotAnEnding.into()),
        DeliveryState::AwaitingAck => match held {
            Held::Queued { name, copy } => {
                let record = AwaitingRecord::new(*id, copy.attempt(), copy.route().byte(), now)
                    .ok_or(OutboxError::NotAnEnding)?;
                RawRecords::delete(transaction, &name)?;
                RawRecords::put(transaction, &awaiting_name(address, id), &record.encode())
            }
            // Only a queued message copy moves to await its acknowledgement.
            Held::Awaiting | Held::Finished(_) => Err(OutboxError::NotAnEnding.into()),
        },
        DeliveryState::Sent
        | DeliveryState::Acknowledged
        | DeliveryState::Failed(_)
        | DeliveryState::Dropped(_) => {
            let held_row = match held {
                Held::Queued { name, .. } => name,
                Held::Awaiting => awaiting_name(address, id),
                // The table never moves a finished record but by a prune.
                Held::Finished(_) => return Err(OutboxError::NotAnEnding.into()),
            };
            RawRecords::delete(transaction, &held_row)?;
            write_terminal(transaction, &terminal_name(address, id), id, next, now)?;
            prune_over_cap(transaction, settings, now)
        }
    }
}

/// Ends copy `id` of `address` as `Acknowledged` at `now`, in the caller's
/// transaction, when it awaits its acknowledgement under exactly that address:
/// the one move an acknowledgement makes ([`finish_in`] with
/// [`Trigger::Acknowledged`]). Returns whether it moved; an acknowledgement of a
/// copy that is unknown, queued, finished or of another address changes
/// nothing and is no error.
///
/// # Errors
/// [`OutboxError::RecordMalformed`] for a row of the copy that is not
/// canonical; [`StoreError::BackendFault`] and the authentication errors of
/// the store.
pub fn acknowledge_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    address: &SessionRecordAddress,
    id: &MessageId,
    now: u64,
) -> Result<bool, StoreError> {
    match finish_in(
        transaction,
        settings,
        address,
        id,
        Trigger::Acknowledged,
        now,
    ) {
        Ok(()) => Ok(true),
        Err(StoreError::Outbox(OutboxError::Transition(_))) => Ok(false),
        Err(other) => Err(other),
    }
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
    drop_range_as(
        transaction,
        settings,
        range,
        ending,
        |name| queued_identity(name).map(|identity| (identity.id, identity.terminal_name)),
        now,
    )
}

/// The one range drop: lists the names of `range`, deletes the range, writes the finished
/// record `ending` for each name that `ended_copy` reads as a canonical copy (its id and the name
/// of its finished record), and prunes the finished records over their cap. A name that is not
/// canonical is deleted with no record. Returns how many rows were removed.
pub(super) fn drop_range_as(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    range: &NameRange,
    ending: DeliveryState,
    ended_copy: impl Fn(&str) -> Option<(MessageId, String)>,
    now: u64,
) -> Result<usize, StoreError> {
    let names = RawRecords::names_with_prefix(transaction, &range.first)?;
    let removed = transaction.delete_name_range(&range.first, &range.end)?;
    for name in &names {
        if let Some((id, terminal_name)) = ended_copy(name) {
            write_terminal(transaction, &terminal_name, &id, ending, now)?;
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
/// awaiting its acknowledgement, the state of its finished record, or `None`
/// for no copy.
///
/// # Errors
/// [`OutboxError::RecordMalformed`] for a queued value that is not the copy of
/// its name, and for an awaiting or a finished record of that id that is not
/// canonical; [`StoreError::BackendFault`] and the authentication errors of
/// the store.
pub fn delivery_state(
    database: &Database,
    address: &SessionRecordAddress,
    id: &MessageId,
) -> Result<Option<DeliveryState>, StoreError> {
    let rows = read_address_rows(database, address)?;
    state_of(database, &rows, address, id)
}
