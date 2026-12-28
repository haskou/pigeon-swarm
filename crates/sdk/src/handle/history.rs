// SPDX-License-Identifier: AGPL-3.0-only
//! The local chat history through the owned handle: one conversation read page by page, newest
//! first, marked as read up to a message, and deleted whole (ADR 0028 sections 2.9 and 2.10).
//!
//! The types here are the sdk's own: the store's cursor, message and direction never reach a
//! caller. A page holds message text, so it is classed secret: no `Debug`, `Display`, `Clone` or
//! `Serialize`, and the text is wiped on drop. The cursor is a position the last page gave; a
//! caller keeps it and hands it back, and an old one past the end of a shortened conversation is
//! [`HandleError::HistoryCursorOutOfRange`].

use std::future::Future;

use pigeon_core::history::retention::RetentionSetting;
use pigeon_store::{
    error::{HistoryError, StoreError},
    history::{Cursor, Direction, MessagePlace as StoredPlace, Page, StoredMessage},
};
use zeroize::Zeroizing;

use super::{
    Handle, HandleError, HistoryPageSize, command::Command, local_read::LocalRead, wire::Slot,
};
use crate::{
    error::SdkError,
    identifiers::AccountId,
    messenger::HistoryRowId,
    profile::{HistoryUsage, HistoryWriteError},
};

/// Where a page of a conversation starts: the position the page before it ended at. Public data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryCursor(u64);

impl HistoryCursor {
    /// The cursor at `position`, as [`HistoryCursor::value`] gave it.
    #[must_use]
    pub const fn new(position: u64) -> Self {
        Self(position)
    }

    /// The position the cursor stands for.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }

    /// The cursor as the store holds it.
    pub(super) const fn to_store(self) -> Cursor {
        Cursor::new(self.0)
    }
}

/// The place of one message in its conversation, as [`HistoryMessage::place`] gives it: what
/// [`Handle::mark_conversation_read`] takes. It has no constructor, so a caller can only hand back
/// a place that a page gave it. It names no contact and no text. Public data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessagePlace(StoredPlace);

impl MessagePlace {
    /// The place as the store holds it.
    pub(super) const fn to_store(self) -> StoredPlace {
        self.0
    }
}

/// Which way a history message went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the two ways of a 1:1 conversation, sent and received, which a front end must each show"
)]
pub enum HistoryDirection {
    /// The user sent it.
    Sent,
    /// The contact sent it.
    Received,
}

impl HistoryDirection {
    /// The direction of a stored message.
    pub(super) const fn of(direction: Direction) -> Self {
        match direction {
            Direction::Sent => Self::Sent,
            Direction::Received => Self::Received,
        }
    }
}

/// One message of a conversation: its direction, the local time it was written at in milliseconds
/// since 1970 (display only; the sender time the wire carries is neither stored nor shown) and its
/// text. No `Debug`, `Display`, `Clone` or `Serialize`: it holds message content.
pub struct HistoryMessage {
    place: MessagePlace,
    direction: HistoryDirection,
    time_ms: u64,
    text: Zeroizing<Vec<u8>>,
}

impl HistoryMessage {
    /// The lasting id of the row: the same after a reopen, different for two equal texts, and
    /// not the position of the row, which a deleted conversation hands out again. For a message
    /// the user sent it is the id [`SendReport::history_row`](crate::messenger::SendReport::history_row)
    /// gave and the one [`Handle::delivery_of_rows`] reads the delivery by. Local data: it is
    /// never sent.
    #[must_use]
    pub const fn id(&self) -> HistoryRowId {
        HistoryRowId::from_core(self.place.0.id())
    }

    /// The place of the message in its conversation, for [`Handle::mark_conversation_read`].
    #[must_use]
    pub const fn place(&self) -> MessagePlace {
        self.place
    }

    /// Which way the message went.
    #[must_use]
    pub const fn direction(&self) -> HistoryDirection {
        self.direction
    }

    /// The local time the message was written at, in milliseconds since 1970.
    #[must_use]
    pub const fn time_ms(&self) -> u64 {
        self.time_ms
    }

    /// The text: strict UTF-8, the text of a message of the protocol.
    #[must_use]
    pub fn text(&self) -> &[u8] {
        &self.text
    }

    /// The text, wiped when the buffer drops.
    #[must_use]
    pub fn into_text(self) -> Zeroizing<Vec<u8>> {
        self.text
    }

    /// The message of a stored one.
    fn of(stored: StoredMessage) -> Self {
        let direction = HistoryDirection::of(stored.direction());
        let time_ms = stored.time_ms();
        Self {
            place: MessagePlace(stored.place()),
            direction,
            time_ms,
            text: stored.into_text(),
        }
    }
}

/// One page of a conversation, newest first. No `Debug`, `Display`, `Clone` or `Serialize`: it holds
/// messages.
pub struct HistoryPage {
    messages: Vec<HistoryMessage>,
    next: Option<HistoryCursor>,
}

impl HistoryPage {
    /// The messages of the page, the newest first.
    #[must_use]
    pub fn messages(&self) -> &[HistoryMessage] {
        &self.messages
    }

    /// Where the next, older page starts; `None` when this page reaches the first message.
    #[must_use]
    pub const fn next_cursor(&self) -> Option<HistoryCursor> {
        self.next
    }

    /// The messages and the cursor of the next page.
    #[must_use]
    pub fn into_parts(self) -> (Vec<HistoryMessage>, Option<HistoryCursor>) {
        (self.messages, self.next)
    }

    /// The page of a stored one.
    pub(super) fn of(page: Page) -> Self {
        let (messages, next) = page.into_parts();
        Self {
            messages: messages.into_iter().map(HistoryMessage::of).collect(),
            next: next.map(|cursor| HistoryCursor(cursor.value())),
        }
    }
}

/// The error of a history call: a stale cursor, a message that is not there and a damaged
/// conversation have a name of their own, every other failure is the store's, as [`SdkError`].
pub(super) fn read_error(error: StoreError) -> HandleError {
    match error {
        StoreError::History(HistoryError::CursorOutOfRange) => HandleError::HistoryCursorOutOfRange,
        StoreError::History(HistoryError::MessageUnknown) => HandleError::HistoryMessageUnknown,
        other if HistoryWriteError::from(other) == HistoryWriteError::Damaged => {
            HandleError::HistoryDamaged
        }
        other => HandleError::Sdk(SdkError::from(other)),
    }
}

impl Handle {
    /// One page of the conversation with `account`, newest first: at most `size` messages that end
    /// before `cursor`, or at the newest message when there is none. A conversation with no
    /// message is an empty page with no cursor. Only messages of confirmed contacts and messages
    /// the user sent are in a history.
    ///
    /// # Errors
    /// The future gives [`HandleError::HistoryCursorOutOfRange`] for a cursor above the end of the
    /// conversation, [`HandleError::HistoryDamaged`] when its rows are not the ones the store
    /// keeps, and [`HandleError::Sdk`] for a store failure.
    pub fn history_page(
        &self,
        account: &AccountId,
        cursor: Option<HistoryCursor>,
        size: HistoryPageSize,
    ) -> impl Future<Output = Result<HistoryPage, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::HistoryPage {
            account: Slot::new(*account),
            cursor: Slot::new(cursor),
            size: Slot::new(size),
            reply,
        })
    }

    /// Marks the conversation with `account` as read up to the message at `place`, that message
    /// included: [`ConversationRow::unread`](super::ConversationRow::unread) then counts the
    /// messages of the contact after it. The place never moves back, so a late call with an older
    /// message changes nothing and succeeds.
    ///
    /// The place stays in the profile of this device. No message, acknowledgement or request
    /// carries it, and it is not a read receipt: neither the contact nor a node learns of it.
    ///
    /// # Errors
    /// The future gives [`HandleError::HistoryMessageUnknown`] when the conversation holds no such
    /// message (it was deleted, or the place is of another conversation),
    /// [`HandleError::HistoryDamaged`] when the rows or the counter it reads are not the ones the
    /// store keeps, and [`HandleError::Sdk`] for a store failure. Nothing changes then.
    pub fn mark_conversation_read(
        &self,
        account: &AccountId,
        place: MessagePlace,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.call(|reply| Command::MarkConversationRead {
            account: Slot::new(*account),
            place: Slot::new(place),
            reply,
        })
    }

    /// What the conversation with `account` and the whole history hold, in charged bytes, and
    /// the two bounds they are held to (ADR 0028 section 2.10). A conversation with no row holds
    /// 0 bytes. The answer names no account.
    ///
    /// # Errors
    /// The future gives [`HandleError::HistoryDamaged`] for a counter or total that is not in the
    /// shape the store writes and [`HandleError::Sdk`] for a store failure.
    pub fn history_usage(
        &self,
        account: &AccountId,
    ) -> impl Future<Output = Result<HistoryUsage, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::HistoryUsage {
            account: Slot::new(*account),
            reply,
        })
    }

    /// Turns the retention of the history on or off: `Some` keeps the newest rows of each
    /// conversation, `None` (the default) keeps every row (ADR 0028 section 2.10). Setting it on, or
    /// to a lower count, prunes at once, in transactions of at most 100 rows; the rule then runs
    /// after the first receive round of each open and every 24 hours. A conversation with a copy
    /// that may still go out is not pruned, and no seen message id is removed.
    ///
    /// The setting is stored first, and the future answers when the old rows are deleted. The other
    /// calls get their turn meanwhile: after each command at most 100 rows are deleted, and the rest
    /// while no command waits, so a receive with a long wait holds the deletion up. The deletion goes
    /// on when the future is dropped. A second call takes effect at once, and both answer at the end.
    /// When the handle closes first the future answers too, and the next open that reads its mailbox
    /// deletes the rest.
    ///
    /// # Errors
    /// The future gives [`HandleError::Sdk`] for a store failure; nothing changes then.
    pub fn set_history_retention(
        &self,
        retention: Option<RetentionSetting>,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.call(|reply| Command::SetHistoryRetention {
            retention: Slot::new(retention),
            reply,
        })
    }

    /// The retention setting: `None` when retention is off, which is the default.
    ///
    /// # Errors
    /// The future gives [`HandleError::HistoryDamaged`] for a stored setting that is not in the
    /// shape the store writes (the prune treats it as off; setting a new one replaces it) and
    /// [`HandleError::Sdk`] for a store failure.
    pub fn history_retention(
        &self,
    ) -> impl Future<Output = Result<Option<RetentionSetting>, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::HistoryRetention { reply })
    }

    /// Deletes the whole conversation with `account` from the history, in one transaction, and with
    /// it every unsent text of the account ([`Handle::store_unsent`]), also when the history has no
    /// row at all: a front end that calls it on an empty chat deletes what the person typed there.
    /// It removes whatever rows exist, so it also clears a damaged conversation (a missing row, a
    /// stray row at the end). The messages of the contact are not touched at any node.
    ///
    /// # Errors
    /// The future gives [`HandleError::HistoryDamaged`] for a counter that is not in the shape the
    /// store writes (nothing is removed; only removing the profile clears it) and
    /// [`HandleError::Sdk`] for a store failure.
    pub fn delete_conversation(
        &self,
        account: &AccountId,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.call(|reply| Command::DeleteConversation {
            account: Slot::new(*account),
            reply,
        })
    }
}
