// SPDX-License-Identifier: AGPL-3.0-only
//! The local chat history of 1:1 conversations: one record family in the
//! profile store, so the text is under the record tags and inside `SQLCipher`
//! like every other record, and nowhere else.
//!
//! `history.v1.<account hex>.m.<index hex>` is one message, written once; the
//! counter `history.v1.<account hex>.n` (8 bytes, big endian) is the index the next
//! message takes. A missing counter is a conversation with no message yet and is
//! created by the first write (ADR 0028 section 2.5.9); a counter that is missing
//! while row 0 exists makes the write fail, never overwrite. Only this module
//! reads or writes an index: a caller passes an account, a text and a time. The
//! rows are contiguous `0..count`, so a read that finds another set of names is
//! [`HistoryError::HistoryDamaged`]. A delete removes whatever exists and so is
//! the way out of such a conversation.
//! The generic writers and deleters refuse the prefix `history.`
//! (`RESERVED_PREFIX`).
//! Layout: ADR 0028 section 2.10, `history.rs`.

mod names;
mod record;
mod window;

use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::send::fetched_lists::ConfirmedSender;
use pigeon_crypto::account::AccountId;
use zeroize::Zeroizing;

use self::window::Window;
use crate::database::{Database, RawRecords, Transaction};
use crate::error::{HistoryError, StoreError};
use crate::outbox;

/// The prefix of every history record name; the account in lower-case hex and
/// the message or counter part follow. Every name that starts with `history.` is
/// reserved for this module (see [`RESERVED_PREFIX`]).
const NAME_PREFIX: &str = "history.v1.";

/// The namespace of the history, closed to the generic writers and deleters.
///
/// The rows are read as a contiguous run with a counter, so a generic writer
/// that could store `history.v1.…` could plant a row the page read would show as
/// a message, or break the run; its rows go only together, with the conversation.
/// Only this module writes and removes these names, through `RawRecords`. The
/// comparison is byte-exact.
pub(crate) const RESERVED_PREFIX: &str = "history.";

/// The most messages one page read returns, and the width of one delete chunk
/// (ADR 0028 section 2.9, "Values"): a page is at most 100 rows of at most one
/// message each, so a read or a delete never holds a whole conversation.
pub const MAX_PAGE_ROWS: usize = 100;

/// Which way a message went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the two ways of a 1:1 conversation, sent and received, which a caller must each show"
)]
pub enum Direction {
    /// The user sent it.
    Sent,
    /// A confirmed contact sent it.
    Received,
}

/// Where a page read starts: the index the last page ended before. A caller
/// keeps it as it was given and hands it back; it never computes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor(u64);

impl Cursor {
    /// The cursor at `value`, as [`Cursor::value`] gave it.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The number the cursor stands for.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }
}

/// One stored message: its direction, the local time it was written at in
/// milliseconds since 1970 (display only: the sender time the wire carries is
/// neither stored nor shown) and its text, wiped on drop. No `Debug`,
/// `Display`, `Clone` or `Serialize`: it holds message content.
pub struct StoredMessage {
    direction: Direction,
    time_ms: u64,
    text: Zeroizing<Vec<u8>>,
}

impl StoredMessage {
    /// Which way the message went.
    #[must_use]
    pub const fn direction(&self) -> Direction {
        self.direction
    }

    /// The local time the message was written at, in milliseconds since 1970.
    #[must_use]
    pub const fn time_ms(&self) -> u64 {
        self.time_ms
    }

    /// The text: 1 to `MAX_TEXT_BYTES` bytes of strict UTF-8.
    #[must_use]
    pub fn text(&self) -> &[u8] {
        &self.text
    }

    /// The text, in the buffer it was read into.
    #[must_use]
    pub fn into_text(self) -> Zeroizing<Vec<u8>> {
        self.text
    }
}

/// One page of a conversation, newest first. No `Debug`: it holds messages.
pub struct Page {
    messages: Vec<StoredMessage>,
    next: Option<Cursor>,
}

impl Page {
    /// The messages of the page, the newest first.
    #[must_use]
    pub fn messages(&self) -> &[StoredMessage] {
        &self.messages
    }

    /// Where the next, older page starts; `None` when this page reaches the
    /// first message of the conversation.
    #[must_use]
    pub const fn next(&self) -> Option<Cursor> {
        self.next
    }

    /// The messages and the cursor of the next page.
    #[must_use]
    pub fn into_parts(self) -> (Vec<StoredMessage>, Option<Cursor>) {
        (self.messages, self.next)
    }
}

/// Stores a message the user sent to `account`, in the caller's transaction, and returns the
/// index of its row: the history index a queued copy of the text carries, so the text can be read
/// back for a new seal of that copy. `account` is the account the send proved, never a claim of a
/// contact card. The row and the first queued copy of the send are written in one transaction,
/// so a write that fails ends the send before any copy exists.
///
/// # Errors
///
/// [`HistoryError::HistoryMalformed`] for a text that is not one valid text or
/// a counter that is not 8 bytes; [`HistoryError::HistoryDamaged`] when a row is
/// already at the next index; [`HistoryError::HistoryCounterOverflow`];
/// [`StoreError::BackendFault`] and the authentication errors of a row read.
/// The transaction rolls back when the caller returns the error.
pub fn record_sent(
    transaction: &Transaction<'_>,
    account: &AccountId,
    time_ms: u64,
    text: &[u8],
) -> Result<u64, StoreError> {
    append(transaction, account, Direction::Sent, time_ms, text)
}

/// Stores a message `sender` sent to this device, in the caller's transaction.
/// The conversation is the account of the confirmed sender: there is no account
/// argument to name another one.
///
/// # Errors
///
/// As [`record_sent`].
pub fn record_received<P>(
    transaction: &Transaction<'_>,
    sender: &ConfirmedSender<P>,
    time_ms: u64,
    text: &[u8],
) -> Result<(), StoreError> {
    let account = sender.as_ref().account_id();
    append(transaction, account, Direction::Received, time_ms, text).map(drop)
}

/// The message the user sent to `account`, row `index` of the conversation: its text, in a
/// zeroizing buffer, and the time it was written at. `None` when there is no such row, the row is
/// not a sent message or its value is not what the writer writes: the text a copy was sealed from
/// is gone, and nothing is left to seal again.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row read. A value that is not
/// a message is the answer `None`, never an error that holds a copy for ever.
pub fn sent_message(
    database: &Database,
    account: &AccountId,
    index: u64,
) -> Result<Option<StoredMessage>, StoreError> {
    sent_of(database.get(&names::message_name(account, index))?)
}

/// [`sent_message`], read inside `transaction`: the row a write of the same transaction sees.
///
/// # Errors
///
/// As [`sent_message`].
pub fn sent_message_in(
    transaction: &Transaction<'_>,
    account: &AccountId,
    index: u64,
) -> Result<Option<StoredMessage>, StoreError> {
    sent_of(transaction.get(&names::message_name(account, index))?)
}

/// The sent message a stored value holds: `None` for no value, a received message or a value that
/// is not a message.
fn sent_of(value: Option<Zeroizing<Vec<u8>>>) -> Result<Option<StoredMessage>, StoreError> {
    let Some(value) = value else {
        return Ok(None);
    };
    match record::decode(value) {
        Ok(message) if message.direction() == Direction::Sent => Ok(Some(message)),
        Ok(_) | Err(StoreError::History(HistoryError::HistoryMalformed)) => Ok(None),
        Err(other) => Err(other),
    }
}

/// The one write path: the value is checked and built first, then the counter is
/// read, the row is inserted at that index and the counter moves up, all in the
/// transaction (its write lock keeps any other writer out between the read and
/// the writes). Returns the index of the row.
fn append(
    transaction: &Transaction<'_>,
    account: &AccountId,
    direction: Direction,
    time_ms: u64,
    text: &[u8],
) -> Result<u64, StoreError> {
    let value = record::encode(direction, time_ms, text)?;
    let index = counter(transaction, account)?;
    let next = window::counter_after(index)?;
    let inserted =
        RawRecords::put_if_absent(transaction, &names::message_name(account, index), &value)?;
    if !inserted {
        return Err(HistoryError::HistoryDamaged.into());
    }
    RawRecords::put(
        transaction,
        &names::counter_name(account),
        &next.to_be_bytes(),
    )?;
    Ok(index)
}

/// The number of messages of the conversation: the counter, or 0 when there is
/// none.
fn counter(reader: &impl RawRecords, account: &AccountId) -> Result<u64, StoreError> {
    let Some(stored) = reader.get(&names::counter_name(account))? else {
        return Ok(0);
    };
    let bytes: [u8; 8] = stored
        .as_slice()
        .try_into()
        .map_err(|_| HistoryError::HistoryMalformed)?;
    Ok(u64::from_be_bytes(bytes))
}

/// One page of the conversation with `account`, newest first: at most `rows`
/// messages ending before `cursor`, or ending at the newest message when there is
/// no cursor.
///
/// # Errors
///
/// [`HistoryError::PageSizeOutOfRange`] for `rows` of 0 or above
/// [`MAX_PAGE_ROWS`] and [`HistoryError::CursorOutOfRange`] for a cursor above
/// the end of the conversation, both before any row is read;
/// [`HistoryError::HistoryDamaged`] when the rows of the page are not exactly the
/// ones the counter says; [`HistoryError::HistoryMalformed`] for a row the
/// writer would not write, which fails the whole page.
pub fn page(
    database: &Database,
    account: &AccountId,
    cursor: Option<Cursor>,
    rows: usize,
) -> Result<Page, StoreError> {
    let window = Window::of_page(counter(database, account)?, cursor, rows)?;
    let messages = read_window(database, account, &window)?;
    Ok(Page {
        messages,
        next: window.next(),
    })
}

/// The messages of `window`, newest first. The names the range returns must be
/// exactly the names of the window's indexes, in order.
fn read_window(
    database: &Database,
    account: &AccountId,
    window: &Window,
) -> Result<Vec<StoredMessage>, StoreError> {
    if window.width() == 0 {
        return Ok(Vec::new());
    }
    let found = database.read_name_range(
        &names::message_name(account, window.first),
        &names::message_name(account, window.end),
    )?;
    let expected: Vec<String> = (window.first..window.end)
        .map(|index| names::message_name(account, index))
        .collect();
    let found_names = found.iter().map(|(name, _)| name.as_str());
    if !found_names.eq(expected.iter().map(String::as_str)) {
        return Err(HistoryError::HistoryDamaged.into());
    }
    found
        .into_iter()
        .rev()
        .map(|(_, value)| record::decode(value))
        .collect()
}

/// Removes every message and the counter of the conversation with `account`, in
/// the caller's transaction, and removes whatever exists: it is the way out of a
/// damaged conversation, so a missing row does not stop it (reads and writes
/// find the damage, a delete repairs it). Rows go in chunks of
/// [`MAX_PAGE_ROWS`], so no step loads a whole conversation: the chunks of
/// `0..count`, then the one chunk past the counter, where a stray row that
/// blocks the next write would sit. A conversation with no row at all (not even
/// the counter) is left as it is.
///
/// The copies of the outbox that carry a text of this conversation, queued or awaiting their
/// acknowledgement, end in the same transaction as `Dropped(HistoryGone)` (`settings` and `now`,
/// unix seconds, are what that drop needs): the index restarts at 0 after a delete, so a live
/// copy would otherwise be sealed again from another message. A control copy holds no text and
/// stays.
///
/// A counter that is not 8 bytes is not repaired here: it stays
/// [`HistoryError::HistoryMalformed`] and only removing the profile clears it.
/// A row that cannot be planted from outside (its tag and the keyed set sum are
/// checked at every open), so a gap comes from a defect of this module, never
/// from an attacker.
///
/// # Errors
///
/// [`HistoryError::HistoryMalformed`] for a counter that is not 8 bytes,
/// [`StoreError::RecordAuthentication`] for a row that does not match its
/// tag. Nothing is removed when the caller returns the error.
pub fn delete_conversation(
    transaction: &Transaction<'_>,
    account: &AccountId,
    settings: &OutboxSettings,
    now: u64,
) -> Result<(), StoreError> {
    let count = counter(transaction, account)?;
    outbox::drop_history_gone_in(transaction, settings, account, now)?;
    for chunk in window::delete_chunks(count).chain([window::stray_chunk(count)]) {
        if chunk.width() == 0 {
            continue;
        }
        transaction.delete_name_range(
            &names::message_name(account, chunk.first),
            &names::message_name(account, chunk.end),
        )?;
    }
    RawRecords::delete(transaction, &names::counter_name(account))?;
    Ok(())
}

#[cfg(test)]
mod tests;
