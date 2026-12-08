// SPDX-License-Identifier: AGPL-3.0-only
//! The delivery state of copies read by their message id alone.
//!
//! A queued row and a finished record both name the session address of the
//! device key that held the id when the copy was sealed. A revocation or a
//! rotation changes that holder, so a reader that must compute the address from
//! the holder of today finds nothing. The message id is 16 random bytes drawn
//! once when the text is first sent and kept across a re-seal, so it names the
//! copy of a device by itself: this read walks the names of the four families
//! and never computes an address.

use std::collections::{HashMap, HashSet};

use pigeon_core::outbox::{MessageId, state::DeliveryState};

use super::awaiting::AwaitingRecord;
use super::copy::QueuedCopy;
use super::held::read_record;
use super::names::{
    AWAITING_PREFIX, PENDING_PREFIX, QUEUED_PREFIX, TERMINAL_PREFIX, awaiting_identity,
    pending_identity, queued_identity, terminal_identity, trailing_id,
};
use super::pending::PendingCopy;
use super::terminal::TerminalRecord;
use crate::database::{Database, RawRecords};
use crate::error::{OutboxError, StoreError};
use crate::history::MAX_PAGE_ROWS;

/// Where copy `id` is in its life: the batch of [`states_of_copies`] over this
/// one id.
///
/// # Errors
/// [`OutboxError::RecordMalformed`] for a pending or queued value that is not
/// the copy of its name (its id and its sequence), and for an awaiting or a
/// finished record of that id that is not canonical; [`StoreError::BackendFault`]
/// and the authentication errors of the store.
pub fn state_of_copy(
    database: &Database,
    id: &MessageId,
) -> Result<Option<DeliveryState>, StoreError> {
    states_of_copies(database, &[*id])?
        .into_iter()
        .next()
        .unwrap_or(Ok(None))
}

/// The delivery states of the copies `ids` (the messages of a history page), in
/// the order asked. For each id: pending while a canonical pending name has its
/// id; else queued, with its kind, while a canonical queued name has it; else
/// awaiting its acknowledgement while an awaiting name has it; else the state of
/// the finished record that has it; else `None` (never queued, or the finished
/// record was pruned). It is public data only: no key, address or blob leaves
/// this function.
///
/// One walk of the names of each family serves every id of the call, never one
/// walk per id, and the only values read are those of the copies found (ADR 0021
/// section 2.6.2, "How the caps and the delivery states are read"). The first
/// canonical name of a family in name order is the copy of an id; a record that
/// is not the copy of its name is the error of that id alone, not of the call.
///
/// # Errors
/// [`OutboxError::TooManyIds`] for more than [`MAX_PAGE_ROWS`] ids, before anything is read;
/// [`StoreError::BackendFault`] and the authentication errors of the store when
/// a walk of the names fails. For one id,
/// [`OutboxError::RecordMalformed`] for a pending or queued value that is not
/// the copy of its name (its id and its sequence), and for an awaiting or a
/// finished record of that id that is not canonical, and the errors of the read
/// of its value.
pub fn states_of_copies(
    database: &Database,
    ids: &[MessageId],
) -> Result<Vec<Result<Option<DeliveryState>, StoreError>>, StoreError> {
    if ids.len() > MAX_PAGE_ROWS {
        return Err(OutboxError::TooManyIds.into());
    }
    let asked: HashSet<MessageId> = ids.iter().copied().collect();
    let mut answers: HashMap<MessageId, CopyState> = HashMap::new();
    for family in FAMILIES {
        for name in RawRecords::names_with_prefix(database, family.prefix)? {
            // The id comes off the end of the name first, so a name of a copy
            // nobody asked for is never parsed whole.
            let Some(id) = trailing_id(&name).filter(|id| asked.contains(id)) else {
                continue;
            };
            if answers.contains_key(&id) {
                continue;
            }
            if let Some(state) = (family.read)(database, &name, &id) {
                answers.insert(id, state);
            }
        }
    }
    Ok(ids
        .iter()
        .map(|id| answers.get(id).copied().unwrap_or(Ok(None)))
        .collect())
}

/// The answer for one copy: its delivery state, or the error of its record.
type CopyState = Result<Option<DeliveryState>, StoreError>;

/// One family of outbox names: where its names start and how a name of it that
/// belongs to copy `id` is read. The families are tried in the order of the
/// array, the order in which a copy is found: pending, queued, awaiting,
/// finished.
struct Family {
    prefix: &'static str,
    /// `None` when `name` is not the canonical name of a copy of `id`.
    read: fn(&Database, &str, &MessageId) -> Option<CopyState>,
}

const FAMILIES: [Family; 4] = [
    Family {
        prefix: PENDING_PREFIX,
        read: pending_state,
    },
    Family {
        prefix: QUEUED_PREFIX,
        read: queued_state,
    },
    Family {
        prefix: AWAITING_PREFIX,
        read: awaiting_state,
    },
    Family {
        prefix: TERMINAL_PREFIX,
        read: terminal_state,
    },
];

fn pending_state(database: &Database, name: &str, id: &MessageId) -> Option<CopyState> {
    let identity = pending_identity(name).filter(|identity| identity.id == *id)?;
    Some(read_pending(database, name, id, identity.sequence))
}

fn read_pending(database: &Database, name: &str, id: &MessageId, sequence: u64) -> CopyState {
    RawRecords::get(database, name)?
        .and_then(|value| PendingCopy::decode(&value))
        .filter(|copy| copy.id() == id && copy.sequence() == sequence)
        .ok_or(OutboxError::RecordMalformed)?;
    Ok(Some(DeliveryState::Pending))
}

fn queued_state(database: &Database, name: &str, id: &MessageId) -> Option<CopyState> {
    let identity = queued_identity(name).filter(|identity| identity.id == *id)?;
    Some(read_queued(database, name, id, identity.sequence))
}

fn read_queued(database: &Database, name: &str, id: &MessageId, sequence: u64) -> CopyState {
    let copy = RawRecords::get(database, name)?
        .and_then(|value| QueuedCopy::decode(&value))
        .filter(|copy| copy.id() == id && copy.sequence() == sequence)
        .ok_or(OutboxError::RecordMalformed)?;
    Ok(Some(DeliveryState::Queued(copy.attempt().kind())))
}

fn awaiting_state(database: &Database, name: &str, id: &MessageId) -> Option<CopyState> {
    awaiting_identity(name).filter(|identity| identity.id == *id)?;
    Some(
        read_record(
            database,
            name,
            id,
            AwaitingRecord::decode,
            AwaitingRecord::id,
        )
        .map(|record| record.map(|record| DeliveryState::AwaitingAck(record.round()))),
    )
}

fn terminal_state(database: &Database, name: &str, id: &MessageId) -> Option<CopyState> {
    (terminal_identity(name).as_ref() == Some(id)).then(|| {
        read_record(
            database,
            name,
            id,
            TerminalRecord::decode,
            TerminalRecord::id,
        )
        .map(|record| record.map(|record| record.state()))
    })
}

#[cfg(test)]
mod tests;
