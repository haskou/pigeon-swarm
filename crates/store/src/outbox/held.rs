// SPDX-License-Identifier: AGPL-3.0-only
//! What the store holds for one copy: the canonical pending row, the canonical queued row, the
//! awaiting record or the finished record, each read back only when its value is exactly the
//! record its name says.
//!
//! A copy is in at most one of the four families, so [`held_copy`] is the one read every move
//! starts from and [`Held::state`] is the state of the table the row stands for.

use pigeon_core::outbox::{MessageId, state::DeliveryState};
use pigeon_crypto::session::record::SessionRecordAddress;

use super::address_rows::{AddressRows, read_address_rows};
use super::awaiting::AwaitingRecord;
use super::copy::QueuedCopy;
use super::names::{awaiting_name, pending_name, queued_name, terminal_name};
use super::pending::PendingCopy;
use super::terminal::TerminalRecord;
use crate::database::{Database, RawRecords};
use crate::error::{OutboxError, StoreError};

/// The finished record of copy `id` of `address` as `reader` sees it.
pub(super) fn read_terminal(
    reader: &impl RawRecords,
    address: &SessionRecordAddress,
    id: &MessageId,
) -> Result<Option<TerminalRecord>, StoreError> {
    read_record(
        reader,
        &terminal_name(address, id),
        id,
        TerminalRecord::decode,
        TerminalRecord::id,
    )
}

/// The record stored under `name`, which must be the canonical one of copy `id`:
/// `decode` reads the value and `id_of` names the copy the record is of. `None` for
/// no row, an error for a row that is not that record.
fn read_record<T>(
    reader: &impl RawRecords,
    name: &str,
    id: &MessageId,
    decode: fn(&[u8]) -> Option<T>,
    id_of: fn(&T) -> &MessageId,
) -> Result<Option<T>, StoreError> {
    read_canonical(reader, name, decode, |record| id_of(record) == id)
}

/// The record stored under `name` when `canonical` accepts the decoded value: `None` for no row,
/// an error for a row that does not decode or that `canonical` refuses.
fn read_canonical<T>(
    reader: &impl RawRecords,
    name: &str,
    decode: fn(&[u8]) -> Option<T>,
    canonical: impl FnOnce(&T) -> bool,
) -> Result<Option<T>, StoreError> {
    let Some(value) = reader.get(name)? else {
        return Ok(None);
    };
    decode(&value)
        .filter(canonical)
        .map(Some)
        .ok_or_else(|| OutboxError::RecordMalformed.into())
}

/// The awaiting record of copy `id` of `address` as `reader` sees it.
fn read_awaiting(
    reader: &impl RawRecords,
    address: &SessionRecordAddress,
    id: &MessageId,
) -> Result<Option<AwaitingRecord>, StoreError> {
    read_record(
        reader,
        &awaiting_name(address, id),
        id,
        AwaitingRecord::decode,
        AwaitingRecord::id,
    )
}

/// The queued copy stored under the canonical queued name `name`, which must say what the name
/// says; an error for a value that does not, and for no row.
fn read_queued_value(
    reader: &impl RawRecords,
    address: &SessionRecordAddress,
    name: &str,
) -> Result<QueuedCopy, StoreError> {
    read_canonical(reader, name, QueuedCopy::decode, |copy| {
        queued_name(address, copy.sequence(), copy.attempt().kind(), copy.id()) == name
    })?
    .ok_or_else(|| OutboxError::RecordMalformed.into())
}

/// The pending text stored under the canonical pending name `name`, which must say what the name
/// says; an error for a value that does not, and for no row.
fn read_pending_value(
    reader: &impl RawRecords,
    address: &SessionRecordAddress,
    name: &str,
) -> Result<PendingCopy, StoreError> {
    read_canonical(reader, name, PendingCopy::decode, |copy| {
        pending_name(address, copy.sequence(), copy.id()) == name
    })?
    .ok_or_else(|| OutboxError::RecordMalformed.into())
}

/// What the store holds for one copy of one address: at most one of the four.
pub(super) enum Held {
    /// The canonical pending row: its name and its text.
    Pending { name: String, copy: PendingCopy },
    /// The canonical queued row: its name and its copy.
    Queued { name: String, copy: QueuedCopy },
    /// The record of a message copy a node took, awaiting its acknowledgement.
    Awaiting(AwaitingRecord),
    /// The finished record.
    Finished(TerminalRecord),
}

impl Held {
    /// The state of the table this row stands for.
    pub(super) fn state(&self) -> DeliveryState {
        match self {
            Self::Pending { .. } => DeliveryState::Pending,
            Self::Queued { copy, .. } => DeliveryState::Queued(copy.attempt().kind()),
            Self::Awaiting(record) => DeliveryState::AwaitingAck(record.round()),
            Self::Finished(record) => record.state(),
        }
    }
}

/// What `reader` holds for copy `id` of `address`: the queued row while a row
/// of `rows` (the queued names of `address`) has its id, at any sequence, else
/// the pending row likewise, else its awaiting record, else its finished record,
/// else `None`.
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
    if let Some(name) = rows.pending_name_of(id) {
        let copy = read_pending_value(reader, address, name)?;
        return Ok(Some(Held::Pending {
            name: name.to_owned(),
            copy,
        }));
    }
    if let Some(record) = read_awaiting(reader, address, id)? {
        return Ok(Some(Held::Awaiting(record)));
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
    read_awaiting(database, address, id)
}

/// The state of copy `id` of `address` as the database holds it now: pending,
/// queued, awaiting its acknowledgement, the state of its finished record, or
/// `None` for no copy.
///
/// # Errors
/// [`OutboxError::RecordMalformed`] for a queued or pending value that is not the copy of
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
