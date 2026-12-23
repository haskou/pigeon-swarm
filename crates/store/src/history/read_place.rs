// SPDX-License-Identifier: AGPL-3.0-only
//! The place up to which the user read a conversation, and the one call that moves it (ADR 0028
//! section 2.10, "Read place").
//!
//! The counter of the conversation holds the place as the first index not read yet, and the number
//! of received rows from it on, so a list of the conversations reads no message to count. A place is
//! named by a message: its index, which is believed only while the row there holds the id of that
//! message, so a message of another conversation, or one that was deleted, marks nothing. The place
//! never moves back.
//!
//! A mark changes the counter of its conversation and no other record. It stays on this device: it
//! is not an acknowledgement and no message carries it.

use pigeon_core::history::row_id::RowId;
use pigeon_crypto::account::AccountId;

use super::{Direction, counter, names, read_window, record, window};
use crate::database::{RawRecords, Transaction};
use crate::error::{HistoryError, StoreError};

/// The place of one message in its conversation, as a page of the history gives it: a caller keeps
/// it as it was given and hands it back to [`mark_read_in`]; it never makes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessagePlace {
    index: u64,
    id: RowId,
}

impl MessagePlace {
    /// The place of the row `id` at `index`.
    pub(super) const fn new(index: u64, id: RowId) -> Self {
        Self { index, id }
    }

    /// The lasting id of the message.
    #[must_use]
    pub const fn id(&self) -> RowId {
        self.id
    }
}

/// Marks the conversation with `account` as read up to the message at `place`, that message
/// included, in the caller's transaction. A place at or below the one held changes nothing.
///
/// # Errors
///
/// [`HistoryError::MessageUnknown`] when the conversation holds no message at `place` with the id
/// of that place; [`HistoryError::HistoryMalformed`] and [`HistoryError::HistoryDamaged`] for a
/// counter or a row the writer would not leave; [`StoreError::BackendFault`] and the
/// authentication errors of a row read. Nothing is written then.
pub fn mark_read_in(
    transaction: &Transaction<'_>,
    account: &AccountId,
    place: MessagePlace,
) -> Result<(), StoreError> {
    let held = counter::read(transaction, account.as_bytes())?;
    if !(held.low()..held.next()).contains(&place.index) {
        return Err(HistoryError::MessageUnknown.into());
    }
    let row = transaction
        .get(&names::message_name(account, place.index))?
        .ok_or(HistoryError::HistoryDamaged)?;
    if record::header(&row)?.id != place.id {
        return Err(HistoryError::MessageUnknown.into());
    }
    // `index` is below `next`, so the next index exists.
    let end = place.index + 1;
    if end <= held.read() {
        return Ok(());
    }
    let received = if end == held.next() {
        held.unread()
    } else {
        received_rows(transaction, account, held.read(), end)?
    };
    counter::write(transaction, &held.read_below(end, received)?)
}

/// The received rows among `first..end`, read a chunk at a time.
fn received_rows(
    reader: &impl RawRecords,
    account: &AccountId,
    first: u64,
    end: u64,
) -> Result<u64, StoreError> {
    let mut received = 0;
    for chunk in window::chunks(first, end) {
        for (_, value) in read_window(reader, account, &chunk)? {
            received += u64::from(record::header(&value)?.direction == Direction::Received);
        }
    }
    Ok(received)
}
