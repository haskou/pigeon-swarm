// SPDX-License-Identifier: AGPL-3.0-only
//! The state of one copy read by its message id alone.
//!
//! A queued row and a finished record both name the session address of the
//! device key that held the id when the copy was sealed. A revocation or a
//! rotation changes that holder, so a reader that must compute the address from
//! the holder of today finds nothing. The message id is 16 random bytes drawn
//! once when the text is first sent and kept across a re-seal, so it names the
//! copy of a device by itself: this read scans the names of the four families
//! and never computes an address.

use pigeon_core::outbox::{MessageId, state::DeliveryState};

use super::awaiting::AwaitingRecord;
use super::copy::QueuedCopy;
use super::held::read_record;
use super::names::{
    AWAITING_PREFIX, PENDING_PREFIX, QUEUED_PREFIX, TERMINAL_PREFIX, awaiting_identity,
    pending_identity, queued_identity, terminal_identity,
};
use super::pending::PendingCopy;
use super::terminal::TerminalRecord;
use crate::database::{Database, RawRecords};
use crate::error::{OutboxError, StoreError};

/// Where copy `id` is in its life: pending while a canonical pending name has its id; else
/// queued, with its kind, while a canonical
/// queued name has its id; else awaiting its acknowledgement while an awaiting
/// name has it; else the state of the finished record that has it; else `None`
/// (never queued, or the finished record was pruned). It is public data only:
/// no key, address or blob leaves this function.
///
/// # Errors
/// [`OutboxError::RecordMalformed`](crate::error::OutboxError::RecordMalformed)
/// for a pending or queued value that is not the copy of its name (its id and its
/// sequence), and for an awaiting or a finished record of that id that is not
/// canonical; [`StoreError::BackendFault`] and the authentication errors of the
/// store.
pub fn state_of_copy(
    database: &Database,
    id: &MessageId,
) -> Result<Option<DeliveryState>, StoreError> {
    for name in RawRecords::names_with_prefix(database, PENDING_PREFIX)? {
        let Some(identity) = pending_identity(&name).filter(|identity| identity.id == *id) else {
            continue;
        };
        RawRecords::get(database, &name)?
            .and_then(|value| PendingCopy::decode(&value))
            .filter(|copy| copy.id() == id && copy.sequence() == identity.sequence)
            .ok_or(OutboxError::RecordMalformed)?;
        return Ok(Some(DeliveryState::Pending));
    }
    for name in RawRecords::names_with_prefix(database, QUEUED_PREFIX)? {
        let Some(identity) = queued_identity(&name).filter(|identity| identity.id == *id) else {
            continue;
        };
        let copy = RawRecords::get(database, &name)?
            .and_then(|value| QueuedCopy::decode(&value))
            .filter(|copy| copy.id() == id && copy.sequence() == identity.sequence)
            .ok_or(OutboxError::RecordMalformed)?;
        return Ok(Some(DeliveryState::Queued(copy.attempt().kind())));
    }
    for name in RawRecords::names_with_prefix(database, AWAITING_PREFIX)? {
        if awaiting_identity(&name).is_some_and(|identity| identity.id == *id) {
            let record = read_record(
                database,
                &name,
                id,
                AwaitingRecord::decode,
                AwaitingRecord::id,
            )?;
            return Ok(record.map(|record| DeliveryState::AwaitingAck(record.round())));
        }
    }
    for name in RawRecords::names_with_prefix(database, TERMINAL_PREFIX)? {
        if terminal_identity(&name).as_ref() == Some(id) {
            let record = read_record(
                database,
                &name,
                id,
                TerminalRecord::decode,
                TerminalRecord::id,
            )?;
            return Ok(record.map(|record| record.state()));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests;
