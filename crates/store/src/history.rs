// SPDX-License-Identifier: AGPL-3.0-only
//! The local chat history of 1:1 conversations: one record family in the
//! profile store, so the text is under the record tags and inside `SQLCipher`
//! like every other record, and nowhere else.
//!
//! `history.v1.<account hex>.m.<index hex>` is one message, written once, and carries the lasting
//! id of its row; `history.v1.i.<id hex>` is the pointer of a sent row, which lists the copies of
//! its send so the delivery of a message is read by that id (`pointer.rs`, `states.rs`); the
//! counter `history.v1.n.<account hex>` holds the lowest live index, the index the next message
//! takes, the value bytes of the rows, the time of the newest row, the place up to which the user
//! read, the received rows after it and the account (`counter.rs`, `read_place.rs`), and
//! `history.v1.total` the rows and value bytes of the profile (`total.rs`); the conversations are
//! listed newest first from the counters (`conversations.rs`). The first write creates the
//! counter; one that is missing while row 0 exists makes the write fail, never overwrite. Only
//! this module reads or writes an index: a caller hands back what it was given. The rows are
//! contiguous `low..next`, so a read that finds another set of names is
//! [`HistoryError::HistoryDamaged`]; a delete removes whatever exists and so is the way out of
//! such a conversation.
//!
//! The history is bounded in charged bytes (`pigeon_core::history`): the one write path checks
//! the verdict of the core rule inside its transaction, before any write, so a row that would
//! pass a bound is [`HistoryError::HistoryFull`] and nothing changes; `room` is the same check
//! without a write. A bound never deletes to make room; the only automatic deleter is the
//! retention prune the user turns on (`retention.rs`), which moves `low` and never `next`.
//! The generic writers and deleters refuse the prefix `history.`
//! (`RESERVED_PREFIX`).
//! Layout: ADR 0028 section 2.10, `history.rs`.

mod conversations;
mod counter;
mod names;
mod pointer;
mod read_place;
mod record;
mod retention;
mod states;
mod total;
mod window;

use pigeon_core::history::charge::{Room, Usage, admit, admit_rows, sent_row_bytes};
use pigeon_core::history::row_id::RowId;
use pigeon_core::history::settings::HistorySettings;
use pigeon_core::outbox::MessageId;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::send::fetched_lists::ConfirmedSender;
use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use zeroize::Zeroizing;

pub use self::conversations::{
    CONVERSATION_PAGE_ROWS, ConversationList, ConversationRow, conversations_in,
};
pub use self::read_place::{MessagePlace, mark_read_in};
pub use self::record::value_len;
pub use self::retention::{PruneStep, prune_chunk_in, retention, set_retention};
pub(crate) use self::states::holds_sent_row;
pub use self::states::{CopyOfRow, RowCopy, RowDelivery, states_of_rows};
use self::window::Window;
use crate::database::{Database, RawRecords, Transaction};
use crate::error::{HistoryError, StoreError};
use crate::message_requests::RequestText;
use crate::{heard_from, outbox};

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
    place: MessagePlace,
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

    /// The lasting id of the row, the same after a reopen and never reused.
    #[must_use]
    pub const fn id(&self) -> RowId {
        self.place.id()
    }

    /// The place of the message in its conversation, which marks the conversation as read up to
    /// it ([`mark_read_in`]).
    #[must_use]
    pub const fn place(&self) -> MessagePlace {
        self.place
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

/// The send a sent row belongs to: the lasting id of its row, the number of devices the send
/// reaches and the copies the transaction that writes the row queues or keeps, each a device id
/// (1 to 127) and the id of its copy, the devices strictly ascending. The first copy of a send
/// writes the row with one copy; a text kept for every device writes it with all of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentRow {
    /// The lasting id of the row.
    pub id: RowId,
    /// How many devices the send reaches, 1 to 127: the pointer of the row is charged at this
    /// size once, so a copy listed later adds nothing.
    pub devices: u8,
    /// The copies of this transaction, at least one.
    pub copies: Vec<(u8, MessageId)>,
}

impl SentRow {
    /// A send to one device whose first copy is queued for device 1 under a new copy id: the
    /// smallest send, which the first copy of a message to a contact with one device is. It lists
    /// a copy that no outbox holds, so only tests build it.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn to_one_device() -> Self {
        Self {
            id: RowId::fresh(),
            devices: 1,
            copies: vec![(1, MessageId::fresh())],
        }
    }
}

/// Stores a message the user sent to `account`, in the caller's transaction, and returns the
/// index of its row: the history index a queued copy of the text carries, so the text can be read
/// back for a new seal of that copy. `account` is the account the send proved, never a claim of a
/// contact card. The row, its pointer (which lists `sent.copies`) and the first queued copy of
/// the send are written in one transaction, so a write that fails ends the send before any copy
/// exists. The row is charged its value and its pointer at the size of `sent.devices`.
///
/// # Errors
///
/// [`HistoryError::HistoryFull`] for a row that would pass the bound of the conversation or of
/// the profile (`settings`), with nothing written;
/// [`HistoryError::HistoryMalformed`] for a text that is not one valid text, a send the pointer
/// layout does not allow or a counter or total the writer would not write;
/// [`HistoryError::HistoryDamaged`] when a row is already at the next index or the id already
/// has a pointer; [`HistoryError::HistoryCounterOverflow`]; [`StoreError::BackendFault`] and the
/// authentication errors of a row read. The transaction rolls back when the caller returns the
/// error.
pub fn record_sent(
    transaction: &Transaction<'_>,
    settings: &HistorySettings,
    account: &AccountId,
    time_ms: u64,
    text: &[u8],
    sent: &SentRow,
) -> Result<u64, StoreError> {
    append(
        transaction,
        settings,
        account,
        (Direction::Sent, time_ms, sent.id),
        text,
        Some(sent),
    )
}

/// Lists the copy `copy` of `device` among the copies of the sent row `row` of the conversation
/// with `account`, at `index`, in the caller's transaction: the commit of a later copy of the
/// same send. Nothing is charged: the pointer was charged at the first copy.
///
/// # Errors
///
/// [`HistoryError::HistoryDamaged`] when the row has no pointer, the pointer is of another
/// place, the device is listed already or every device of the send is;
/// [`HistoryError::HistoryMalformed`] for a stored pointer the writer would not write;
/// [`StoreError::BackendFault`].
pub fn add_sent_copy_in(
    transaction: &Transaction<'_>,
    account: &AccountId,
    index: u64,
    row: &RowId,
    device: u8,
    copy: MessageId,
) -> Result<(), StoreError> {
    pointer::add_copy(transaction, row, (account.as_bytes(), index), device, copy)
}

/// Stores a message `sender` sent to this device, in the caller's transaction, under the row id
/// `id`. The conversation is the account of the confirmed sender: there is no account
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
    id: RowId,
    text: &[u8],
) -> Result<(), StoreError> {
    let account = sender.as_ref().account_id();
    append(
        transaction,
        settings,
        account,
        (Direction::Received, time_ms, id),
        text,
        None,
    )
    .map(drop)
}

/// Stores a text of a message request that the user accepts now, under a new row id and with the
/// time it was opened at, as a message received from `account`: only the move of the texts of a
/// request calls it (`message_requests/accept.rs`).
///
/// # Errors
///
/// As [`record_sent`].
pub(crate) fn append_request_text_in(
    transaction: &Transaction<'_>,
    settings: &HistorySettings,
    account: &AccountId,
    text: &RequestText,
) -> Result<(), StoreError> {
    let row = (Direction::Received, text.time_ms(), RowId::fresh());
    append(transaction, settings, account, row, text.text(), None).map(drop)
}

/// Whether the rows `added` would fit the conversation with the account of `account` bytes and the
/// profile now, read-only: the verdict each append reaches in its transaction
/// (`message_requests::room` builds the rows of a send and of an acceptance).
///
/// # Errors
///
/// [`HistoryError::HistoryMalformed`] for a counter or total the writer would not write;
/// [`StoreError::BackendFault`] and the authentication errors of a row read.
pub(crate) fn room(
    database: &Database,
    settings: &HistorySettings,
    account: &[u8; ACCOUNT_ID_LEN],
    added: Usage,
) -> Result<Room, StoreError> {
    let conversation = counter::read(database, account)?.usage();
    let profile = total::read(database, conversation)?;
    Ok(admit_rows(settings, conversation, profile, added))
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
/// [`HistoryError::HistoryMalformed`] for a counter or total the writer would not write;
/// [`StoreError::BackendFault`] and the authentication errors of a row read.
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
    sent_of(index, database.get(&names::message_name(account, index))?)
}

/// The sent message the stored value of row `index` holds: `None` for no value, a received message
/// or a value that is not a message.
fn sent_of(
    index: u64,
    value: Option<Zeroizing<Vec<u8>>>,
) -> Result<Option<StoredMessage>, StoreError> {
    let Some(value) = value else {
        return Ok(None);
    };
    match record::decode(index, value) {
        Ok(message) if message.direction() == Direction::Sent => Ok(Some(message)),
        Ok(_) | Err(StoreError::History(HistoryError::HistoryMalformed)) => Ok(None),
        Err(other) => Err(other),
    }
}

/// The one write path: the value is checked and built first, then the counter and the total
/// are read and the core rule gives its verdict, before any write; only then the row is
/// inserted at the index of the counter, the pointer of a sent row is written beside it and the
/// counter and the total move up, all in the transaction (its write lock keeps any other writer
/// out between the reads and the writes). A sent row counts its pointer too, at the size of its
/// devices. A received row marks last that its account wrote (`heard_from.rs`), so the mark is
/// stored with the first row of the account and with nothing else. Returns the index of the row.
fn append(
    transaction: &Transaction<'_>,
    settings: &HistorySettings,
    account: &AccountId,
    (direction, time_ms, id): (Direction, u64, RowId),
    text: &[u8],
    sent: Option<&SentRow>,
) -> Result<u64, StoreError> {
    let value = record::encode(direction, time_ms, &id, text)?;
    let counted = match sent {
        Some(sent) => sent_row_bytes(value.len() as u64, u64::from(sent.devices)),
        None => value.len() as u64,
    };
    let held = counter::read(transaction, account.as_bytes())?;
    let conversation = held.usage();
    let profile = total::read(transaction, conversation)?;
    if let Room::Full(scope) = admit(settings, conversation, profile, counted) {
        return Err(HistoryError::HistoryFull(scope).into());
    }
    let overflow = || StoreError::from(HistoryError::HistoryCounterOverflow);
    let conversation_after = held
        .with_row(direction, counted, time_ms)
        .ok_or_else(overflow)?;
    let profile_after = profile.with_row(counted).ok_or_else(overflow)?;
    let index = held.next();
    let pointer = sent
        .map(|sent| {
            pointer::Pointer::new(account.as_bytes(), index, sent.devices, sent.copies.clone())
        })
        .transpose()?;
    let inserted =
        RawRecords::put_if_absent(transaction, &names::message_name(account, index), &value)?;
    if !inserted {
        return Err(HistoryError::HistoryDamaged.into());
    }
    if let Some(pointer) = &pointer {
        pointer::write_new(transaction, &id, pointer)?;
    }
    counter::write(transaction, &conversation_after)?;
    total::write(transaction, profile_after)?;
    if direction == Direction::Received {
        heard_from::mark_in(transaction, account)?;
    }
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
    let rows = read_window(database, account, &window)?;
    let messages = (window.first..window.end)
        .rev()
        .zip(rows.into_iter().rev())
        .map(|(index, (_, value))| record::decode(index, value))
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
/// the counter) is left as it is; its unsent texts go, as below.
///
/// The copies of the outbox that carry a text of this conversation, queued or awaiting their
/// acknowledgement, end in the same transaction as `Dropped(HistoryGone)` (`settings` and `now`,
/// unix seconds, are what that drop needs): the index restarts at 0 after a delete, so a live
/// copy would otherwise be sealed again from another message. A control copy holds no text and
/// stays. Every unsent text of the account is deleted in the same transaction, also when the
/// conversation has no row.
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
    let chunks = window::chunks(held.low(), held.next());
    for chunk in chunks.chain([window::stray_chunk(held.next())]) {
        if chunk.width() == 0 {
            continue;
        }
        remove_pointers_of_chunk(transaction, account, &chunk)?;
        transaction.delete_name_range(
            &names::message_name(account, chunk.first),
            &names::message_name(account, chunk.end),
        )?;
    }
    RawRecords::delete(transaction, &names::counter_name(account.as_bytes()))?;
    total::write(transaction, total::rebuild(transaction)?)
}

/// Removes the pointers of the sent rows of `chunk` (at most [`MAX_PAGE_ROWS`] rows), read from
/// the chunk before it goes, so a row that is removed leaves no pointer that could answer for
/// it. A row that cannot be read as a sent row has no pointer to find: a delete is the way out
/// of a damaged conversation and never stops on one.
fn remove_pointers_of_chunk(
    transaction: &Transaction<'_>,
    account: &AccountId,
    chunk: &Window,
) -> Result<(), StoreError> {
    let rows = transaction.read_name_range(
        &names::message_name(account, chunk.first),
        &names::message_name(account, chunk.end),
    )?;
    for (_, value) in rows {
        if let Some(id) = record::sent_id(&value) {
            pointer::remove(transaction, &id)?;
        }
    }
    Ok(())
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
