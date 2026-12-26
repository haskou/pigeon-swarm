// SPDX-License-Identifier: AGPL-3.0-only
//! A queued copy that carries on a message already in the outbox: the one new seal of a copy
//! that no acknowledgement answered ([`reseal_in`]), and the copy of the next route that replaces
//! a copy that no node took ([`reroute_in`]).
//!
//! Both run inside the transaction of the seal, so the ratchet step, the delete of the old row
//! and the new queued row commit together or not at all, and both keep the message id: a message
//! has one id and one live copy per address over the queued, awaiting and finished families. A
//! continuation takes the queued caps only, because the message already holds its awaiting room
//! or its queue place; a full queue refuses it and the caller's transaction rolls back. It stays
//! in the network of the copy it replaces, and it keeps where that copy may be acknowledged.

use pigeon_core::outbox::{
    MessageId,
    attempt::Attempt,
    settings::OutboxSettings,
    state::{Admission, Trigger, transition},
};
use pigeon_crypto::session::record::SessionRecordAddress;

use super::address_rows::read_address_rows;
use super::copy::{QueuedCopy, Route};
use super::held::{Held, held_copy};
use super::names::awaiting_name;
use super::queue::put_queued;
use super::state_key::SealedBlob;
use crate::database::{RawRecords, Transaction};
use crate::error::{OutboxError, StoreError};

/// Seals again the copy `copy.id()` of `address` that awaits its acknowledgement of the first
/// round: its awaiting record is deleted and `copy`, the one re-sealed copy of the same message
/// (attempt `0x02`, same id, history index and network), is queued at the next sequence of the
/// address. The only move from an awaiting record to a queued row.
///
/// # Errors
/// [`OutboxError::Transition`] when the copy does not await its acknowledgement as the first
/// round (it is queued, finished, already re-sealed or unknown);
/// [`OutboxError::CopyInvalid`] for a copy that is not a re-seal of the awaiting copy (another
/// attempt, history index or network); [`OutboxError::OutboxFull`] when the queued caps refuse it
/// (nothing is written); [`OutboxError::RecordMalformed`] for a row of the copy that is not
/// canonical; [`StoreError::BackendFault`] and the authentication errors of the store.
pub fn reseal_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    address: &SessionRecordAddress,
    copy: &QueuedCopy,
) -> Result<(), StoreError> {
    let rows = read_address_rows(transaction, address)?;
    let held = held_copy(transaction, &rows, address, copy.id())?;
    transition(held.as_ref().map(Held::state), Trigger::ResealDue).map_err(OutboxError::from)?;
    let Some(Held::Awaiting(record)) = held else {
        return Err(OutboxError::NotAnEnding.into());
    };
    let Attempt::Reseal { history_index } = copy.attempt() else {
        return Err(OutboxError::CopyInvalid.into());
    };
    let first = record.ack_place();
    if record.attempt().history_index() != history_index || first.network != copy.route().network()
    {
        return Err(OutboxError::CopyInvalid.into());
    }
    RawRecords::delete(transaction, &awaiting_name(address, copy.id()))?;
    put_queued(
        transaction,
        settings,
        address,
        rows.next_sequence()?,
        copy,
        first.reach,
        Admission::Continuation,
    )
}

/// Stores `sealed`, the seal for the next route `route` of the queued copy `id` of `address`, in
/// the place of that copy: the old queued row is deleted and the new one has the same id, attempt,
/// history index, enqueue time and sequence, so the message keeps its turn before the copies that
/// were queued after it. A text names the state of the new seal, never that of the old one. It
/// keeps one live copy and one id, so the receiver shows it once.
///
/// # Errors
/// [`OutboxError::Transition`] when the copy is not queued (a node took it, it ended or it is
/// unknown); [`OutboxError::CopyInvalid`] for a blob or a route the layout refuses, and for a
/// route in another network; [`OutboxError::OutboxFull`] when the queued caps refuse the new copy
/// (nothing is written); [`OutboxError::RecordMalformed`] for a row of the copy that is not
/// canonical; [`StoreError::BackendFault`] and the authentication errors of the store.
pub fn reroute_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    address: &SessionRecordAddress,
    id: &MessageId,
    route: Route,
    sealed: SealedBlob<'_>,
) -> Result<(), StoreError> {
    let rows = read_address_rows(transaction, address)?;
    let held = held_copy(transaction, &rows, address, id)?;
    transition(held.as_ref().map(Held::state), Trigger::Rerouted).map_err(OutboxError::from)?;
    let Some(Held::Queued { name, copy: old }) = held else {
        return Err(OutboxError::NotAnEnding.into());
    };
    if route.network() != old.route().network() {
        return Err(OutboxError::CopyInvalid.into());
    }
    let replacement = QueuedCopy::new(*id, old.enqueued_at(), route, old.attempt(), sealed)?;
    RawRecords::delete(transaction, &name)?;
    put_queued(
        transaction,
        settings,
        address,
        old.sequence(),
        &replacement,
        old.ack_place().reach,
        Admission::Continuation,
    )
}
