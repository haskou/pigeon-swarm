// SPDX-License-Identifier: AGPL-3.0-only
//! The list of conversations through the owned handle: one row for each contact with a history,
//! newest first, each with the local name and the trust state of the contact, the number of unread
//! messages, the time and a preview of the newest message and, when that message is the user's
//! own, where it is delivered (ADR 0028 sections 2.9 and 2.10, "Conversation list").
//!
//! A page holds the contact graph of the user and a part of the text of each conversation, so it
//! is classed secret: no `Debug`, `Display`, `Clone` or `Serialize`, and the preview is wiped on
//! drop. Open message requests are a list of their own and are not here. Which cursors still hold
//! is the rule of the `contact_list::revision` module, with a [`Revisions`] of its own; two
//! rules live here and nowhere else: the cut of a preview ([`cut_preview`]) and the rows a page
//! shows ([`ConversationPage::of`]).

use std::future::Future;

use pigeon_store::error::StoreError;
use pigeon_store::history::{
    ConversationList, ConversationRow as StoredRow, RowDelivery as StoredDelivery,
};
use zeroize::Zeroizing;

use super::{
    ConversationListPageSize, Handle, HandleError, HistoryDirection, PreviewLength,
    contact_list::{ContactTrustState, PageCut, Revision, Revisions, cut_page},
    local_read::LocalRead,
    wire::Slot,
};
use crate::{error::SdkError, identifiers::AccountId, messenger::RowDelivery};

/// The accounts of the list as the counters hold them, in the order of the list: what two reads
/// are compared by.
pub(super) type Order = [u8; pigeon_crypto::account::ACCOUNT_ID_LEN];

/// Where a page of the list of conversations starts: the number of rows before it, in the order
/// of the list the page before it was cut from. The owner thread alone makes it and it has no
/// constructor from numbers, so a caller can only hand back a cursor that a page gave it. It names
/// no contact. Public data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConversationListCursor {
    /// The order of the list the position counts in.
    revision: Revision,
    /// The number of rows before the page.
    position: usize,
}

impl ConversationListCursor {
    /// The cursor of the page that a cut says comes next.
    const fn of((revision, position): (Revision, usize)) -> Self {
        Self { revision, position }
    }

    /// The number of rows before the page: where the store starts reading.
    pub(super) const fn position(self) -> usize {
        self.position
    }
}

/// One conversation of the list. No `Debug`, `Display`, `Clone` or `Serialize`: it names a contact
/// of the user and holds a part of a message.
pub struct ConversationRow {
    account_id: AccountId,
    local_name: Option<String>,
    trust: Option<ContactTrustState>,
    unread: u64,
    time_ms: u64,
    direction: HistoryDirection,
    preview: Zeroizing<Vec<u8>>,
    cut: bool,
    delivery: Option<Result<RowDelivery, HandleError>>,
}

impl ConversationRow {
    /// The account of the contact: the id every command on one contact takes.
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    /// The name the user gave the contact, as [`Handle::contact_local_name`] reads it; `None`
    /// when the user gave none and when the stored name does not read back.
    #[must_use]
    pub fn local_name(&self) -> Option<&str> {
        self.local_name.as_deref()
    }

    /// The trust state of the contact, read from its trust record when the page was made: no key
    /// and no signature is checked. `None` when the record does not read back: show no claim then,
    /// neither that the contact is verified nor that it is not.
    #[must_use]
    pub const fn trust(&self) -> Option<ContactTrustState> {
        self.trust
    }

    /// The number of messages of the contact after the place up to which the user read the
    /// conversation ([`Handle::mark_conversation_read`]). It has no upper limit, and the messages
    /// the user sent are not in it. Neither is a text that was handed out but not stored because
    /// the history was full.
    #[must_use]
    pub const fn unread(&self) -> u64 {
        self.unread
    }

    /// The local time the newest message was written at, in milliseconds since 1970: the time the
    /// list is ordered by.
    #[must_use]
    pub const fn time_ms(&self) -> u64 {
        self.time_ms
    }

    /// Which way the newest message went.
    #[must_use]
    pub const fn direction(&self) -> HistoryDirection {
        self.direction
    }

    /// The start of the text of the newest message: at most the [`PreviewLength`] of the call, cut
    /// at a character boundary, so it is strict UTF-8.
    #[must_use]
    pub fn preview(&self) -> &[u8] {
        &self.preview
    }

    /// Whether the text of the newest message is longer than [`ConversationRow::preview`].
    #[must_use]
    pub const fn preview_is_cut(&self) -> bool {
        self.cut
    }

    /// The preview, wiped when the buffer drops.
    #[must_use]
    pub fn into_preview(self) -> Zeroizing<Vec<u8>> {
        self.preview
    }

    /// Where the copies of the newest message are, when the user sent it, as
    /// [`Handle::delivery_of_rows`] answers for its id; `None` when the contact sent it. Only the
    /// newest message is asked, never an older one of the conversation. The error of the read of
    /// this one message is its own.
    #[must_use]
    pub const fn delivery(&self) -> Option<&Result<RowDelivery, HandleError>> {
        self.delivery.as_ref()
    }
}

/// One page of the list of conversations, newest first. A page can hold fewer rows than were asked
/// for, or none, and still have a next cursor: a conversation whose contact does not read back
/// keeps its place in the list and has no row ([`ConversationPage::left_out`]). Only a page with
/// no cursor is the last one. No `Debug`, `Display`, `Clone` or `Serialize`: it holds contacts and
/// messages of the user.
pub struct ConversationPage {
    rows: Vec<ConversationRow>,
    next: Option<ConversationListCursor>,
    left_out: usize,
}

impl ConversationPage {
    /// The rows of the page, in the order of the list.
    #[must_use]
    pub fn rows(&self) -> &[ConversationRow] {
        &self.rows
    }

    /// The rows of the page, moved out.
    #[must_use]
    pub fn into_rows(self) -> Vec<ConversationRow> {
        self.rows
    }

    /// Where the next page starts; `None` when this page reaches the end of the list.
    #[must_use]
    pub const fn next_cursor(&self) -> Option<ConversationListCursor> {
        self.next
    }

    /// How many conversations of this page have no row, because no accepted contact that reads
    /// back is stored for them. The count of this page alone: add those of every page for the
    /// whole list.
    #[must_use]
    pub const fn left_out(&self) -> usize {
        self.left_out
    }

    /// The page that `list` holds, read at the position `cursor` names (`None`: the start) for at
    /// most `size` rows. `revisions` is what the owner thread remembers of the order of the list;
    /// this read becomes its last. The delivery of the own newest messages is in the list already,
    /// read by the store with the rows.
    ///
    /// # Errors
    /// [`HandleError::ConversationListChanged`] for a cursor that was made at another order of the
    /// list, or by another owner thread.
    pub(super) fn of(
        list: ConversationList,
        (cursor, size, preview): (
            Option<ConversationListCursor>,
            ConversationListPageSize,
            PreviewLength,
        ),
        revisions: &mut Revisions<Order>,
    ) -> Result<Self, HandleError> {
        let (order, stored) = list.into_parts();
        let cut = cut_of(order, (cursor, size), revisions)?;
        let left_out = cut.positions.len().saturating_sub(stored.len());
        let rows = stored
            .into_iter()
            .map(|row| ConversationRow::of(row, preview))
            .collect();
        Ok(Self {
            rows,
            next: cut.next.map(ConversationListCursor::of),
            left_out,
        })
    }
}

impl ConversationRow {
    /// The row of a stored conversation, its newest message cut to `preview`. The full text drops
    /// here, wiped, and only the preview leaves.
    fn of(stored: StoredRow, preview: PreviewLength) -> Self {
        let (account_id, time_ms) = (AccountId::from_crypto(*stored.account()), stored.last_ms());
        let local_name = stored.local_name().map(|name| name.as_str().to_owned());
        let trust = stored.trust().map(ContactTrustState::of_read);
        let unread = stored.unread();
        let (newest, delivery) = stored.into_newest_and_delivery();
        let text = newest.text();
        let kept = cut_preview(text, preview);
        Self {
            account_id,
            local_name,
            trust,
            unread,
            time_ms,
            direction: HistoryDirection::of(newest.direction()),
            cut: kept.len() < text.len(),
            delivery: delivery.map(delivery_of),
            preview: kept,
        }
    }
}

/// The delivery of the newest message as the handle gives it: the answer of the store for that
/// one message, or its own error.
fn delivery_of(stored: Result<StoredDelivery, StoreError>) -> Result<RowDelivery, HandleError> {
    stored
        .map_err(SdkError::from)
        .and_then(RowDelivery::of)
        .map_err(HandleError::Sdk)
}

/// The page that `cursor` and `size` name in the list whose order is `order`: its positions, and
/// where the next one starts. `revisions` is what the owner thread remembers of the order of the
/// list; this read becomes its last.
///
/// # Errors
/// [`HandleError::ConversationListChanged`] for a cursor that was made at another order of the
/// list, or by another owner thread.
fn cut_of(
    order: Vec<Order>,
    (cursor, size): (Option<ConversationListCursor>, ConversationListPageSize),
    revisions: &mut Revisions<Order>,
) -> Result<PageCut, HandleError> {
    cut_page(
        revisions,
        order,
        cursor.map(|cursor| (cursor.revision, cursor.position)),
        size.rows(),
    )
    .ok_or(HandleError::ConversationListChanged)
}

/// The start of `text`, at most `preview` bytes of it, cut at the last character boundary that
/// fits and copied into a wiping buffer of exactly its length. `text` is strict UTF-8, as every
/// text of the history is, so a byte that is not a continuation byte starts a character.
fn cut_preview(text: &[u8], preview: PreviewLength) -> Zeroizing<Vec<u8>> {
    let limit = preview.bytes().min(text.len());
    let end = (0..=limit)
        .rev()
        .find(|&at| at == text.len() || !is_continuation(text[at]))
        .unwrap_or(0);
    Zeroizing::new(text[..end].to_vec())
}

/// Whether `byte` continues a character of UTF-8 instead of starting one.
const fn is_continuation(byte: u8) -> bool {
    byte & 0b1100_0000 == 0b1000_0000
}

impl Handle {
    /// One page of the list of conversations: one row for each contact that has a history, newest
    /// first by the local time of its newest message, at most `size` rows from `cursor` on, or from
    /// the first row when there is none. A history with no conversation is an empty page with no
    /// cursor.
    ///
    /// **A row** is the contact with its local name and its trust state, the number of unread
    /// messages, the time and the direction of its newest message, the start of its text (at most
    /// `preview` bytes, cut at a character boundary) and, when that message is the user's own,
    /// where its copies are ([`ConversationRow::delivery`], the answer of
    /// [`Handle::delivery_of_rows`] for that one message; no older message is read). The accounts
    /// of the open message requests are not in the list: they have a list of their own
    /// ([`Handle::message_requests`]) and join this one when accepted. A conversation has a row
    /// only for an accepted contact that reads back: a contact that is not stored, a contact or a
    /// correspondent record that does not read back, and a request record that does not read back
    /// leave it out.
    ///
    /// **Order.** The time of the newest message first, equal times by the bytes of the account
    /// id. A message, a deleted conversation or contact, or an accepted request changes it.
    ///
    /// **Pages.** Every call reads the list anew. A cursor holds as long as the order does: when
    /// it changed since the page that gave the cursor, or another handle gave it, the call is
    /// refused with [`HandleError::ConversationListChanged`] and gives no row: read from the first
    /// page again. It asks no node. Cost: one range read of the counters and one of the heads of
    /// the open requests, then, for each row of the page (at most 16), the correspondent record,
    /// the contact, its local name, its trust record and the newest message and, for an own newest
    /// message, its pointer. The number of unread messages is in the counter. One walk of the
    /// names of the outbox serves the whole page and reads no value of a queued copy. The measured
    /// cost, with the open and a send, and what it leaves out (contacts with long key lists) are in
    /// ADR 0028 section 2.10, "Cost of the conversation list".
    ///
    /// # Errors
    /// The future gives [`HandleError::ConversationListChanged`] for a stale cursor,
    /// [`HandleError::HistoryDamaged`] when a counter or a newest row is not in the shape the store
    /// writes, and [`HandleError::Sdk`] for a store failure.
    pub fn conversations(
        &self,
        cursor: Option<ConversationListCursor>,
        size: ConversationListPageSize,
        preview: PreviewLength,
    ) -> impl Future<Output = Result<ConversationPage, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::Conversations {
            cursor: Slot::new(cursor),
            size: Slot::new(size),
            preview: Slot::new(preview),
            reply,
        })
    }
}

#[cfg(test)]
mod tests;
