// SPDX-License-Identifier: AGPL-3.0-only
//! The delivery of sent messages read by the lasting id of their rows (ADR 0021 section 2.6.2,
//! "The id of a sent message"): the pointer of a row names the copies of its send, and the one
//! walk of the outbox of [`outbox::states_of_copies`] gives each copy its state.
//!
//! An id answers only for a row that still holds it. A missing pointer, a row that is gone, a
//! received row, or a row at the place of the pointer that holds another id is
//! [`RowDelivery::Unknown`], so a pointer that outlived its row, or that a delete missed, never
//! answers for the message that took the index afterwards. A listed copy whose record is gone
//! is [`CopyOfRow::Gone`]: it ended and its finished record was pruned, which is not waiting.
//! States are read for own rows only; a received id is unknown.

use std::collections::HashMap;

use pigeon_core::history::row_id::RowId;
use pigeon_core::outbox::{MessageId, state::DeliveryState};
use pigeon_crypto::account::ACCOUNT_ID_LEN;

use super::pointer::Pointer;
use super::{Direction, MAX_PAGE_ROWS, StoredMessage, names, pointer, record};
use crate::database::{Database, RawRecords};
use crate::error::{HistoryError, StoreError};
use crate::outbox::copy_states;

/// Where one copy of a message is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyOfRow {
    /// The copy is in the outbox in this state, or ended with it and its record is still held.
    State(DeliveryState),
    /// The copy ended and its finished record was pruned: nothing is waiting.
    Gone,
}

/// One copy of the send of a row: the device it went to and where it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RowCopy {
    /// The device id, 1 to 127.
    pub device: u8,
    /// Where its copy is.
    pub copy: CopyOfRow,
}

/// What an id of a row answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowDelivery {
    /// No own row holds this id: it never existed, was deleted or pruned, or is a received row.
    Unknown,
    /// The send of the row: `devices`, the number of devices it reaches (1 to 127, as the send
    /// counted them), and the `copies` committed for them, one per device a copy was committed
    /// for, by ascending device. A device that could not be sealed has no copy, so fewer copies
    /// than `devices` is a send some device did not get a copy of.
    Copies {
        /// The number of devices the send reaches.
        devices: u8,
        /// The copies, by ascending device.
        copies: Vec<RowCopy>,
    },
}

/// The copies of the send behind each of `ids`, in the order asked, with the state of each. One
/// walk of the outbox serves every id of the call, never one walk per id.
///
/// # Errors
/// [`HistoryError::PageSizeOutOfRange`] for more than [`MAX_PAGE_ROWS`] ids, before anything is
/// read; [`StoreError::BackendFault`] and the authentication errors of the store when the walk
/// of the outbox fails. For one id, [`HistoryError::HistoryMalformed`] for a pointer or a row
/// the writer would not write, and the errors of the state of one of its copies.
pub fn states_of_rows(
    database: &Database,
    ids: &[RowId],
) -> Result<Vec<Result<RowDelivery, StoreError>>, StoreError> {
    if ids.len() > MAX_PAGE_ROWS {
        return Err(HistoryError::PageSizeOutOfRange.into());
    }
    let listed = ids.iter().map(|id| copies_of_row(database, id)).collect();
    deliveries_of(database, listed)
}

/// The copies that each entry of `listed` names (`None` answers for nothing), with the state of
/// each, in the order of `listed`. One walk of the outbox serves every copy, and none is made
/// when no entry names a copy. The one body behind [`states_of_rows`] and the conversation list.
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of the store when the walk of the
/// outbox fails. For one entry, the error it carries and the errors of the state of one of its
/// copies.
pub(super) fn deliveries_of(
    reader: &impl RawRecords,
    listed: Vec<CopiesOfRow>,
) -> Result<Vec<Result<RowDelivery, StoreError>>, StoreError> {
    let every_copy: Vec<MessageId> = listed
        .iter()
        .flatten()
        .flatten()
        .flat_map(|send| send.copies.iter().map(|(_, copy)| *copy))
        .collect();
    let states: HashMap<MessageId, Result<Option<DeliveryState>, StoreError>> =
        if every_copy.is_empty() {
            HashMap::new()
        } else {
            copy_states(reader, &every_copy)?
        };
    Ok(listed
        .into_iter()
        .map(|send| {
            let Some(send) = send? else {
                return Ok(RowDelivery::Unknown);
            };
            let copies = send
                .copies
                .into_iter()
                .map(|(device, copy)| {
                    let state = states.get(&copy).copied().unwrap_or(Ok(None))?;
                    Ok(RowCopy {
                        device,
                        copy: state.map_or(CopyOfRow::Gone, CopyOfRow::State),
                    })
                })
                .collect::<Result<_, StoreError>>()?;
            Ok(RowDelivery::Copies {
                devices: send.devices,
                copies,
            })
        })
        .collect())
}

/// Whether a sent row holds `id`: the rule by which [`states_of_rows`] knows an id.
///
/// # Errors
/// [`HistoryError::HistoryMalformed`] for a pointer or a row the writer would not write;
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub(crate) fn holds_sent_row(reader: &impl RawRecords, id: &RowId) -> Result<bool, StoreError> {
    Ok(copies_of_row(reader, id)?.is_some())
}

/// The send the pointer of `id` lists, when its row still holds `id`; none for an id that
/// answers for nothing.
fn copies_of_row(reader: &impl RawRecords, id: &RowId) -> CopiesOfRow {
    let Some(pointer) = pointer::read(reader, id)? else {
        return Ok(None);
    };
    let place = (*pointer.account(), pointer.index());
    let name = names::message_name_of(&place.0, place.1);
    let Some(value) = reader.get(&name)? else {
        return Ok(None);
    };
    Ok(copies_the_row_holds(
        &pointer,
        id,
        (&place, &record::decode(place.1, value)?),
    ))
}

/// The send the pointer of the sent row `held` lists, for a row the caller read already: the
/// newest row of a conversation, at `place`. The row is not read again.
pub(super) fn copies_of_held_row(
    reader: &impl RawRecords,
    held: &StoredMessage,
    place: &Place,
) -> CopiesOfRow {
    let id = held.id();
    let Some(pointer) = pointer::read(reader, &id)? else {
        return Ok(None);
    };
    Ok(copies_the_row_holds(&pointer, &id, (place, held)))
}

/// The one barrier of the delivery of a row: the send of `pointer`, when it names the place of
/// the row and that row is a sent row that holds `id`. A pointer that outlived its row, a
/// pointer of another place and a received row answer for nothing.
fn copies_the_row_holds(
    pointer: &Pointer,
    id: &RowId,
    ((account, index), row): (&Place, &StoredMessage),
) -> Option<ListedSend> {
    let names_the_place = pointer.account() == account && pointer.index() == *index;
    (names_the_place && row.direction() == Direction::Sent && row.id() == *id).then(|| ListedSend {
        devices: pointer.devices(),
        copies: pointer.copies().to_vec(),
    })
}

/// Where a row is: the account of its conversation and its index.
pub(super) type Place = ([u8; ACCOUNT_ID_LEN], u64);

/// What the pointer of a sent row lists: the devices its send reaches and the copies committed
/// so far, by device.
pub(super) struct ListedSend {
    devices: u8,
    copies: Vec<(u8, MessageId)>,
}

/// The send a row lists, none for a row that answers for nothing, or the error of reading it.
pub(super) type CopiesOfRow = Result<Option<ListedSend>, StoreError>;
