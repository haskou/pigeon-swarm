// SPDX-License-Identifier: AGPL-3.0-only
//! How one copy moves out of the queue or out of its wait: a node that took
//! it, its age limit, a custodian that refused it, the acknowledgement of its
//! receiver, and a copy no acknowledgement answered.
//!
//! Every move is one the table of `pigeon_core::outbox::state` allows:
//! [`finish_in`] deletes the pending, queued or awaiting row and writes the finished
//! record (or, for a message copy a node took, the awaiting record) in the
//! caller's transaction. Nothing writes a queued row from a finished or an
//! awaiting one but the re-seal of `continuation`, and none from a pending one
//! but `enqueue_in` with its kept admission. The range drops are in
//! `drops`, the prune is in `pruning`.

use pigeon_core::outbox::{
    MessageId,
    settings::OutboxSettings,
    state::{DeliveryState, Trigger, transition},
};
use pigeon_crypto::session::record::SessionRecordAddress;

use super::address_rows::read_address_rows;
use super::awaiting::AwaitingRecord;
use super::held::{Held, held_copy};
use super::names::{awaiting_name, terminal_name};
use super::pruning::prune_over_cap;
use super::terminal::TerminalRecord;
use crate::database::{RawRecords, Transaction};
use crate::error::{OutboxError, StoreError};

/// The terminal state `trigger` ends a queued copy of every kind in, per the
/// table: the one end of a range drop by reason. The drop of a removed device
/// ends each copy by its kind and does not ask this.
pub(super) fn ending_of(trigger: Trigger) -> Result<DeliveryState, StoreError> {
    trigger
        .ends_any_queued()
        .ok_or_else(|| OutboxError::NotAnEnding.into())
}

/// Moves copy `id` of `address` by `trigger` at `now`, in one transaction step.
/// A move to a terminal state deletes the queued or awaiting row and writes the
/// finished record, then prunes the finished records when they are over their
/// cap (the retention is applied only by [`super::prune_terminal_in`]); a node that
/// took a message copy replaces its queued row by its awaiting record, which keeps the state the
/// copy was sealed on and the time it is due by `settings`. The re-seal of
/// a copy awaiting its acknowledgement is [`super::reseal_in`], not this move.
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
        // A retry keeps the copy where it is, a re-seal and the move of a pending text are their
        // own moves: nothing to write.
        DeliveryState::Pending | DeliveryState::Queued(_) => Err(OutboxError::NotAnEnding.into()),
        DeliveryState::AwaitingAck(_) => match held {
            Held::Queued { name, copy } => {
                let record = AwaitingRecord::of_taken(&copy, settings, now)
                    .ok_or(OutboxError::NotAnEnding)?;
                RawRecords::delete(transaction, &name)?;
                RawRecords::put(transaction, &awaiting_name(address, id), &record.encode())
            }
            // Only a queued message copy moves to await its acknowledgement.
            Held::Pending { .. } | Held::Awaiting(_) | Held::Finished(_) => {
                Err(OutboxError::NotAnEnding.into())
            }
        },
        DeliveryState::Sent
        | DeliveryState::Acknowledged
        | DeliveryState::Failed(_)
        | DeliveryState::Dropped(_) => {
            let held_row = match held {
                Held::Pending { name, .. } | Held::Queued { name, .. } => name,
                Held::Awaiting(_) => awaiting_name(address, id),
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
/// transaction, when it awaits its acknowledgement under exactly that address, or was sealed again
/// and is still queued there: the one move an acknowledgement makes ([`finish_in`] with
/// [`Trigger::Acknowledged`]). Returns whether it moved; an acknowledgement of a copy that is
/// unknown, queued and never taken by a node, finished or of another address changes nothing and is
/// no error.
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

/// Writes the finished record `name` for `id`.
pub(super) fn write_terminal(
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
