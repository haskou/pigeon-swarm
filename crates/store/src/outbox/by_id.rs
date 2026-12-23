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
//!
//! The state of a pending or queued copy is in its name. The state of an awaiting or finished
//! one is in its record, and the records that a call asks of one account are read in one range
//! read, never one by one: a row can list a copy for each of 127 devices.

use std::collections::{HashMap, HashSet};

use pigeon_core::outbox::{MessageId, state::DeliveryState};

use super::awaiting::AwaitingRecord;
use super::names::{
    AWAITING_PREFIX, NameRange, PENDING_PREFIX, QUEUED_PREFIX, TERMINAL_PREFIX, account_part,
    awaiting_identity, pending_identity, queued_identity, terminal_identity, trailing_id,
};
use super::terminal::TerminalRecord;
use crate::database::{Database, RawRecords};
use crate::error::{OutboxError, StoreError};
use crate::history::MAX_PAGE_ROWS;

/// Where copy `id` is in its life: the batch of [`states_of_copies`] over this
/// one id.
///
/// # Errors
/// [`OutboxError::RecordMalformed`] for an awaiting or a finished record of that id that is not
/// canonical; [`StoreError::BackendFault`] and the authentication errors of the store.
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
/// One walk of the names of each family serves every id of the call, never one walk per id, and
/// the only values read are awaiting and finished records of the accounts whose copies were found
/// (ADR 0021 section 2.6.2, "How the caps and the delivery states are read"). The first canonical
/// name of a family in name order is the copy of an id; a record that is not the copy of its name
/// is the error of that id alone, not of the call.
///
/// # Errors
/// [`OutboxError::TooManyIds`] for more than [`MAX_PAGE_ROWS`] ids, before anything is read;
/// [`StoreError::BackendFault`] and the authentication errors of the store when
/// a walk of the names fails. For one id, [`OutboxError::RecordMalformed`] for an awaiting or a
/// finished record of that id that is not canonical, and the errors of the range read that
/// gives its record.
pub fn states_of_copies(
    database: &Database,
    ids: &[MessageId],
) -> Result<Vec<Result<Option<DeliveryState>, StoreError>>, StoreError> {
    if ids.len() > MAX_PAGE_ROWS {
        return Err(OutboxError::TooManyIds.into());
    }
    let answers = copy_states(database, ids)?;
    Ok(ids
        .iter()
        .map(|id| answers.get(id).copied().unwrap_or(Ok(None)))
        .collect())
}

/// The answer of every id in `ids` that has a record, by id: one walk of the names of each
/// family and one range read for each account with awaiting or finished copies among them,
/// whatever the number of ids. The caller bounds the ids ([`states_of_copies`] refuses more than
/// a page; the lookup of the copies of the rows of a page asks for at most a page of rows times
/// the devices of a send).
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of the store when a walk of the
/// names fails.
pub(crate) fn copy_states(
    reader: &impl RawRecords,
    ids: &[MessageId],
) -> Result<HashMap<MessageId, CopyState>, StoreError> {
    let asked: HashSet<MessageId> = ids.iter().copied().collect();
    let mut answers: HashMap<MessageId, CopyState> = HashMap::new();
    for family in FAMILIES {
        let mut records = Vec::new();
        for name in reader.names_with_prefix(family.prefix)? {
            // The id comes off the end of the name first, so a name of a copy
            // nobody asked for is never parsed whole.
            let Some(id) = trailing_id(&name).filter(|id| asked.contains(id)) else {
                continue;
            };
            if answers.contains_key(&id) {
                continue;
            }
            match family.state {
                StateIn::Name(state_of) => {
                    if let Some(state) = state_of(&name) {
                        answers.insert(id, Ok(Some(state)));
                    }
                }
                StateIn::Record { is_canonical, .. } => {
                    if is_canonical(&name) {
                        records.push(Found { name, id });
                    }
                }
            }
        }
        if let StateIn::Record { state_of, .. } = family.state {
            let same_account = |one: &Found, next: &Found| {
                account_part(&one.name, family.prefix) == account_part(&next.name, family.prefix)
            };
            for of_account in records.chunk_by(same_account) {
                read_states(reader, of_account, state_of, &mut answers);
            }
        }
    }
    Ok(answers)
}

/// Answers each copy of `found`, records of one family in name order, from one read of the range
/// from the first to the last of them. A record that went away since its name was read is no copy;
/// a range that does not read is the error of every copy in it.
fn read_states(
    reader: &impl RawRecords,
    found: &[Found],
    state_of: StateOfRecord,
    answers: &mut HashMap<MessageId, CopyState>,
) {
    let (Some(first), Some(last)) = (found.first(), found.last()) else {
        return;
    };
    let range = NameRange::through(&first.name, &last.name);
    let rows = reader.read_name_range(&range.first, &range.end);
    for Found { name, id } in found {
        let answer = match &rows {
            Ok(rows) => rows
                .binary_search_by(|(row, _)| row.cmp(name))
                .ok()
                .map(|at| state_of(&rows[at].1, id).ok_or(OutboxError::RecordMalformed.into()))
                .transpose(),
            Err(error) => Err(*error),
        };
        // The first name of an id in name order is its copy.
        answers.entry(*id).or_insert(answer);
    }
}

/// The answer for one copy: its delivery state, or the error of its record.
pub(crate) type CopyState = Result<Option<DeliveryState>, StoreError>;

/// The canonical name of a record that an asked copy has, and the id of the copy.
struct Found {
    name: String,
    id: MessageId,
}

/// The state that a record of copy `id` says; `None` when the value is not the canonical record
/// of that copy.
type StateOfRecord = fn(&[u8], &MessageId) -> Option<DeliveryState>;

/// Where the state of a copy of a family is read.
#[derive(Clone, Copy)]
enum StateIn {
    /// In the name: `None` for a name that is not canonical. The value, up to 262 447 bytes for
    /// a queued copy, is never read, so a page costs the same for a copy of any size.
    Name(fn(&str) -> Option<DeliveryState>),
    /// In the record under a canonical name.
    Record {
        is_canonical: fn(&str) -> bool,
        state_of: StateOfRecord,
    },
}

/// One family of outbox names: where its names start and where the state of its copies is.
struct Family {
    prefix: &'static str,
    state: StateIn,
}

/// The families in the order in which a copy is found: pending, queued, awaiting, finished.
const FAMILIES: [Family; 4] = [
    Family {
        prefix: PENDING_PREFIX,
        state: StateIn::Name(|name| pending_identity(name).map(|_| DeliveryState::Pending)),
    },
    Family {
        prefix: QUEUED_PREFIX,
        state: StateIn::Name(|name| queued_identity(name)?.kind.map(DeliveryState::Queued)),
    },
    Family {
        prefix: AWAITING_PREFIX,
        state: StateIn::Record {
            is_canonical: |name| awaiting_identity(name).is_some(),
            state_of: |value, id| {
                let record = AwaitingRecord::decode(value).filter(|record| record.id() == id)?;
                Some(DeliveryState::AwaitingAck(record.round()))
            },
        },
    },
    Family {
        prefix: TERMINAL_PREFIX,
        state: StateIn::Record {
            is_canonical: |name| terminal_identity(name).is_some(),
            state_of: |value, id| {
                let record = TerminalRecord::decode(value).filter(|record| record.id() == id)?;
                Some(record.state())
            },
        },
    },
];

#[cfg(test)]
mod tests;
