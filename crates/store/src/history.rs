// SPDX-License-Identifier: AGPL-3.0-only
//! The local chat history of 1:1 conversations: one record family in the
//! profile store, so the text is under the record tags and inside `SQLCipher`
//! like every other record, and nowhere else.
//!
//! `history.v1.<account hex>.m.<index hex>` is one message, written once; the counter
//! `history.v1.n.<account hex>` holds the lowest live index, the index the next message takes
//! and the value bytes of the rows, and `history.v1.total` the rows and value bytes of the
//! profile (`counter.rs`, `total.rs`). A missing counter is a conversation with no message yet and
//! is created by the first write (ADR 0028 section 2.5.9); a counter that is missing while row 0
//! exists makes the write fail, never overwrite. Only this module reads or writes an index: a
//! caller passes an account, a text and a time. The rows are contiguous `low..next`, so a read
//! that finds another set of names is [`HistoryError::HistoryDamaged`]. A delete removes whatever
//! exists and so is the way out of such a conversation.
//!
//! The history is bounded in charged bytes (`pigeon_core::history`): the one write path checks
//! the verdict of the core rule inside its transaction, before any write, so a row that would
//! pass a bound is [`HistoryError::HistoryFull`] and nothing changes; [`room`] is the same
//! check without a write. A bound never deletes to make room; the only automatic deleter is the
//! retention prune the user turns on (`retention.rs`), which moves `low` and never `next`.
//! The generic writers and deleters refuse the prefix `history.`
//! (`RESERVED_PREFIX`).
//! Layout: ADR 0028 section 2.10, `history.rs`.

mod counter;
mod names;
mod record;
mod retention;
mod total;
mod window;

use pigeon_core::history::charge::{Room, Usage, admit};
use pigeon_core::history::settings::HistorySettings;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::send::fetched_lists::ConfirmedSender;
use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use zeroize::Zeroizing;

pub use self::record::value_len;
pub use self::retention::{PruneStep, prune_chunk_in, retention, set_retention};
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
/// [`HistoryError::HistoryFull`] for a row that would pass the bound of the conversation or of
/// the profile (`settings`), with nothing written;
/// [`HistoryError::HistoryMalformed`] for a text that is not one valid text or a counter or
/// total the writer would not write; [`HistoryError::HistoryDamaged`] when a row is already at
/// the next index; [`HistoryError::HistoryCounterOverflow`]; [`StoreError::BackendFault`] and the
/// authentication errors of a row read. The transaction rolls back when the caller returns the
/// error.
pub fn record_sent(
    transaction: &Transaction<'_>,
    settings: &HistorySettings,
    account: &AccountId,
    time_ms: u64,
    text: &[u8],
) -> Result<u64, StoreError> {
    append(
        transaction,
        settings,
        account,
        Direction::Sent,
        time_ms,
        text,
    )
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
    settings: &HistorySettings,
    sender: &ConfirmedSender<P>,
    time_ms: u64,
    text: &[u8],
) -> Result<(), StoreError> {
    let account = sender.as_ref().account_id();
    append(
        transaction,
        settings,
        account,
        Direction::Received,
        time_ms,
        text,
    )
    .map(drop)
}

/// Whether a text of `text_len` bytes would fit the conversation with the account of `account`
/// bytes (the bytes a contact card claims, which a send proves before it writes) and the profile
/// now, read-only: the verdict [`record_sent`] reaches in its transaction, asked before anything
/// is resolved, fetched or sealed. A write that follows asks again inside its transaction.
///
/// # Errors
///
/// [`HistoryError::HistoryMalformed`] for a counter or total the writer would not write;
/// [`StoreError::BackendFault`] and the authentication errors of a row read.
pub fn room(
    database: &Database,
    settings: &HistorySettings,
    account: &[u8; ACCOUNT_ID_LEN],
    text_len: usize,
) -> Result<Room, StoreError> {
    let conversation = counter::read(database, account)?.usage();
    let profile = total::read(database, conversation)?;
    Ok(admit(
        settings,
        conversation,
        profile,
        record::value_len(text_len),
    ))
}

/// What the history holds, as the bounds count it: the rows and value bytes of one conversation
/// and of the whole profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryUsage {
    /// The conversation with the account that was asked for.
    pub conversation: Usage,
    /// Every conversation of the profile.
    pub profile: Usage,
}

/// The usage of the conversation with `account` and of the profile, read-only.
///
/// # Errors
///
/// As [`room`].
pub fn usage(database: &Database, account: &AccountId) -> Result<HistoryUsage, StoreError> {
    let conversation = counter::read(database, account.as_bytes())?.usage();
    let profile = total::read(database, conversation)?;
    Ok(HistoryUsage {
        conversation,
        profile,
    })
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

/// The one write path: the value is checked and built first, then the counter and the total
/// are read and the core rule gives its verdict, before any write; only then the row is
/// inserted at the index of the counter and the counter and the total move up, all in the
/// transaction (its write lock keeps any other writer out between the reads and the writes).
/// Returns the index of the row.
fn append(
    transaction: &Transaction<'_>,
    settings: &HistorySettings,
    account: &AccountId,
    direction: Direction,
    time_ms: u64,
    text: &[u8],
) -> Result<u64, StoreError> {
    let value = record::encode(direction, time_ms, text)?;
    let value_len = value.len() as u64;
    let held = counter::read(transaction, account.as_bytes())?;
    let conversation = held.usage();
    let profile = total::read(transaction, conversation)?;
    if let Room::Full(scope) = admit(settings, conversation, profile, value_len) {
        return Err(HistoryError::HistoryFull(scope).into());
    }
    let overflow = || StoreError::from(HistoryError::HistoryCounterOverflow);
    let conversation_after = held.with_row(value_len).ok_or_else(overflow)?;
    let profile_after = profile.with_row(value_len).ok_or_else(overflow)?;
    let index = held.next();
    let inserted =
        RawRecords::put_if_absent(transaction, &names::message_name(account, index), &value)?;
    if !inserted {
        return Err(HistoryError::HistoryDamaged.into());
    }
    counter::write(transaction, account.as_bytes(), &conversation_after)?;
    total::write(transaction, profile_after)?;
    Ok(index)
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
    let held = counter::read(database, account.as_bytes())?;
    let window = Window::of_page(held.low(), held.next(), cursor, rows)?;
    let messages = read_window(database, account, &window)?
        .into_iter()
        .rev()
        .map(|(_, value)| record::decode(value))
        .collect::<Result<_, _>>()?;
    Ok(Page {
        messages,
        next: window.next(held.low()),
    })
}

/// The names and the stored values of the rows of a window.
type WindowRows = Vec<(String, Zeroizing<Vec<u8>>)>;

/// The rows of `window`, oldest first, with their names. The names the range returns must be
/// exactly the names of the window's indexes, in order.
fn read_window(
    reader: &impl RawRecords,
    account: &AccountId,
    window: &Window,
) -> Result<WindowRows, StoreError> {
    if window.width() == 0 {
        return Ok(Vec::new());
    }
    let found = reader.read_name_range(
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
    Ok(found)
}

/// Removes every message and the counter of the conversation with `account`, in
/// the caller's transaction, and removes whatever exists: it is the way out of a
/// damaged conversation, so a missing row does not stop it (reads and writes
/// find the damage, a delete repairs it). Rows go in chunks of
/// [`MAX_PAGE_ROWS`], so no step loads a whole conversation: the chunks of
/// `low..next`, then the one chunk past the counter, where a stray row that
/// blocks the next write would sit. The retention setting is not part of a
/// conversation and stays. A conversation with no row at all (not even
/// the counter) is left as it is.
///
/// The copies of the outbox that carry a text of this conversation, queued or awaiting their
/// acknowledgement, end in the same transaction as `Dropped(HistoryGone)` (`settings` and `now`,
/// unix seconds, are what that drop needs): the index restarts at 0 after a delete, so a live
/// copy would otherwise be sealed again from another message. A control copy holds no text and
/// stays.
///
/// The total of the profile is rebuilt from the counters left, whatever it held, so a delete
/// also repairs a total that drifted or is malformed, and removes it when no row is left.
///
/// A counter that the writer would not write, of this conversation or of another one that the
/// rebuild reads, is not repaired here: it stays [`HistoryError::HistoryMalformed`] and only
/// removing the profile clears it. A row that cannot be planted from outside (its tag and the
/// keyed set sum are checked at every open), so a gap comes from a defect of this module, never
/// from an attacker.
///
/// # Errors
///
/// [`HistoryError::HistoryMalformed`] for a counter the writer would not write,
/// [`StoreError::RecordAuthentication`] for a row that does not match its
/// tag. Nothing is removed when the caller returns the error.
pub fn delete_conversation(
    transaction: &Transaction<'_>,
    account: &AccountId,
    settings: &OutboxSettings,
    now: u64,
) -> Result<(), StoreError> {
    let held = counter::read(transaction, account.as_bytes())?;
    outbox::drop_history_gone_in(transaction, settings, account, now)?;
    let chunks = window::delete_chunks(held.low(), held.next());
    for chunk in chunks.chain([window::stray_chunk(held.next())]) {
        if chunk.width() == 0 {
            continue;
        }
        transaction.delete_name_range(
            &names::message_name(account, chunk.first),
            &names::message_name(account, chunk.end),
        )?;
    }
    RawRecords::delete(transaction, &names::counter_name(account.as_bytes()))?;
    total::write(transaction, total::rebuild(transaction)?)
}

/// Whether the counter of the conversation with `account` reads back, so a removal of the
/// conversation that starts after it does not fail on it: nothing is written.
///
/// # Errors
///
/// [`HistoryError::HistoryMalformed`] for a counter the writer would not write;
/// [`StoreError::BackendFault`].
pub(crate) fn conversation_reads_back_in(
    transaction: &Transaction<'_>,
    account: &AccountId,
) -> Result<(), StoreError> {
    counter::read(transaction, account.as_bytes()).map(drop)
}

#[cfg(test)]
mod tests;
