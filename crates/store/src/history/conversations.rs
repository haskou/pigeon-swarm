// SPDX-License-Identifier: AGPL-3.0-only
//! The list of the conversations (ADR 0028 section 2.10, "Conversation list"): the order of every
//! conversation by the time of its newest row, and the newest row of the conversations of one
//! page.
//!
//! The store has records and no query language, so the list is record reads inside the
//! transaction, sorted in memory. One range read over the counters (`history.v1.n.`) gives every
//! conversation with the time of its newest row, which the counter holds; the accounts of the open
//! message requests, a list of their own, are left out; the rest is ordered by the newest time
//! first and by account bytes among equal times. Only the conversations of the page are read
//! further, at most [`CONVERSATION_PAGE_ROWS`] of them: the stored contact, its local name, its
//! trust record and one row each, the newest. The number of unread messages is in the counter, so
//! no message is read for it. A counter whose name is not the one computed from its account, or
//! that the writer would not write, fails the whole list closed. A conversation is listed only for
//! an accepted correspondent: an account with no correspondent record, or with one that does not
//! read back, is no row, so a damaged request record never puts a stranger among the
//! conversations. The delivery of every newest row the user sent is read in the same call, from the
//! pointer of the row and one walk of the outbox, and the newest row itself is not read a second
//! time.

use pigeon_core::contacts::trust::TrustRead;
use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};

use super::counter::{Counter, decode_named};
use super::names::{self, COUNTER_PREFIX};
use super::states::{CopiesOfRow, RowDelivery, copies_of_held_row, deliveries_of};
use super::{Direction, StoredMessage, record};
use crate::database::{RawRecords, Transaction, range_of_prefix};
use crate::error::{ContactError, HistoryError, StoreError};
use crate::local_names::{self, LocalName};
use crate::{contacts, correspondents, message_requests};

/// One conversation of a page: its account with the local name and the trust record of the
/// contact, the time of its newest row, its unread messages, that row and, when the user sent it,
/// where its copies are. No `Debug`: it holds message text.
pub struct ConversationRow {
    account: AccountId,
    local_name: Option<LocalName>,
    trust: Option<TrustRead>,
    last_ms: u64,
    unread: u64,
    newest: StoredMessage,
    delivery: Option<Result<RowDelivery, StoreError>>,
}

impl ConversationRow {
    /// The account of the contact the conversation is with.
    #[must_use]
    pub const fn account(&self) -> &AccountId {
        &self.account
    }

    /// The local name of the contact; `None` when the user gave none and when its record does not
    /// read back.
    #[must_use]
    pub const fn local_name(&self) -> Option<&LocalName> {
        self.local_name.as_ref()
    }

    /// What the store holds about the trust in the contact; `None` when its record does not read
    /// back, which says neither that the contact is verified nor that it is not.
    #[must_use]
    pub const fn trust(&self) -> Option<&TrustRead> {
        self.trust.as_ref()
    }

    /// The received messages after the place up to which the user read the conversation.
    #[must_use]
    pub const fn unread(&self) -> u64 {
        self.unread
    }

    /// The local time of the newest row in milliseconds, the key the list is ordered by.
    #[must_use]
    pub const fn last_ms(&self) -> u64 {
        self.last_ms
    }

    /// The newest row of the conversation, sent or received.
    #[must_use]
    pub const fn newest(&self) -> &StoredMessage {
        &self.newest
    }

    /// The newest row, moved out.
    #[must_use]
    pub fn into_newest(self) -> StoredMessage {
        self.newest
    }

    /// Where the copies of the newest row are, as [`states_of_rows`](super::states_of_rows) gives
    /// them for its id; `None` when the contact sent the row. The error of one row is its own.
    #[must_use]
    pub const fn delivery(&self) -> Option<&Result<RowDelivery, StoreError>> {
        self.delivery.as_ref()
    }

    /// The newest row and its delivery, moved out.
    #[must_use]
    pub fn into_newest_and_delivery(
        self,
    ) -> (StoredMessage, Option<Result<RowDelivery, StoreError>>) {
        (self.newest, self.delivery)
    }
}

/// The conversations of one page and the order of the whole list. No `Debug`: it names the
/// contacts of the user.
pub struct ConversationList {
    order: Vec<[u8; ACCOUNT_ID_LEN]>,
    rows: Vec<ConversationRow>,
}

impl ConversationList {
    /// The accounts of every listed conversation, in the order of the list: what tells a caller
    /// that two reads saw one order.
    #[must_use]
    pub fn order(&self) -> &[[u8; ACCOUNT_ID_LEN]] {
        &self.order
    }

    /// The rows of the page, in the order of the list.
    #[must_use]
    pub fn rows(&self) -> &[ConversationRow] {
        &self.rows
    }

    /// The order and the rows, moved out.
    #[must_use]
    pub fn into_parts(self) -> (Vec<[u8; ACCOUNT_ID_LEN]>, Vec<ConversationRow>) {
        (self.order, self.rows)
    }
}

/// What the order of the list needs of one counter.
struct Head {
    last_ms: u64,
    account: [u8; ACCOUNT_ID_LEN],
    newest_index: u64,
    unread: u64,
}

/// The order of the list: the newest time first, the account bytes among equal times.
fn by_newest_first(first: &Head, second: &Head) -> std::cmp::Ordering {
    second
        .last_ms
        .cmp(&first.last_ms)
        .then_with(|| first.account.cmp(&second.account))
}

/// The most conversations one page of the list holds: the size that was measured (ADR 0028
/// section 2.10, "Cost of the conversation list"), whose read, added to the open of a full
/// profile and to the larger send, stays under 1 000 ms for contacts with the usual key list. No
/// device key of a contact is checked for a row, so a long key list adds the read of its bytes.
pub const CONVERSATION_PAGE_ROWS: usize = 16;

/// The conversations, newest first, and the rows of the page that starts at position `start` and
/// holds at most `size` of them. A `start` past the end is an empty page. A conversation whose
/// contact record is missing or whose layout does not read back is left out of the page, as the
/// list of contacts to send leaves it out; it stays in `order`, which is the order of the counters.
/// A row shows no device key, so a contact whose only fault is one that is not canonical is listed.
///
/// # Errors
/// [`HistoryError::PageSizeOutOfRange`] for a `size` of 0 or above [`CONVERSATION_PAGE_ROWS`],
/// before anything is read; [`HistoryError::HistoryMalformed`] for a counter the writer would not
/// write or a newest row it would not write; [`HistoryError::HistoryDamaged`] when the counter
/// names a newest row that is not stored; [`StoreError::BackendFault`] and the authentication
/// errors of a row read. The delivery of each own newest row is its own `Result` (the error of
/// reading its pointer or one copy); the walk of the outbox that serves the page fails the whole
/// call.
pub fn conversations_in(
    transaction: &Transaction<'_>,
    start: usize,
    size: usize,
) -> Result<ConversationList, StoreError> {
    if size == 0 || size > CONVERSATION_PAGE_ROWS {
        return Err(HistoryError::PageSizeOutOfRange.into());
    }
    let heads = ordered_heads(transaction)?;
    let order: Vec<[u8; ACCOUNT_ID_LEN]> = heads.iter().map(|head| head.account).collect();
    let start = start.min(heads.len());
    let end = start.saturating_add(size).min(heads.len());
    let mut rows = Vec::with_capacity(end - start);
    let mut listed: Vec<CopiesOfRow> = Vec::new();
    let mut own: Vec<usize> = Vec::new();
    for head in &heads[start..end] {
        let Some(row) = row_of(transaction, head)? else {
            continue;
        };
        if row.newest.direction() == Direction::Sent {
            own.push(rows.len());
            listed.push(copies_of_held_row(
                transaction,
                &row.newest,
                &(head.account, head.newest_index),
            ));
        }
        rows.push(row);
    }
    let deliveries = deliveries_of(transaction, listed)?;
    for (at, delivery) in own.into_iter().zip(deliveries) {
        rows[at].delivery = Some(delivery);
    }
    Ok(ConversationList { order, rows })
}

/// Every conversation with a counter, except the open message requests, newest first.
fn ordered_heads(transaction: &Transaction<'_>) -> Result<Vec<Head>, StoreError> {
    let requests = message_requests::open_accounts_in(transaction)?;
    let (first, end) = range_of_prefix(COUNTER_PREFIX);
    let mut heads = Vec::new();
    for (name, value) in transaction.read_name_range(&first, &end)? {
        let counter = decode_named(&name, &value)?;
        if !requests.contains(counter.account()) {
            heads.push(head_of(&counter));
        }
    }
    heads.sort_unstable_by(by_newest_first);
    Ok(heads)
}

fn head_of(counter: &Counter) -> Head {
    Head {
        last_ms: counter.last_ms(),
        account: *counter.account(),
        newest_index: counter.next() - 1,
        unread: counter.unread(),
    }
}

/// The row of the conversation of `head`: its contact, with the local name and the trust record,
/// and its newest message; `None` when the account is no accepted correspondent (or its record
/// does not read back) or no readable contact is stored for it. The delivery is read by the
/// caller, once for the whole page.
fn row_of(
    transaction: &Transaction<'_>,
    head: &Head,
) -> Result<Option<ConversationRow>, StoreError> {
    match correspondents::contains_bytes_in(transaction, &head.account) {
        Ok(true) => {}
        Ok(false) | Err(StoreError::Contact(ContactError::CorrespondentMalformed)) => {
            return Ok(None);
        }
        Err(other) => return Err(other),
    }
    let account = match contacts::account_of_claim_in(transaction, &head.account) {
        Ok(Some(account)) => account,
        Ok(None) | Err(StoreError::Contact(ContactError::ContactMalformed)) => return Ok(None),
        Err(other) => return Err(other),
    };
    let stored = transaction
        .get(&names::message_name_of(&head.account, head.newest_index))?
        .ok_or(HistoryError::HistoryDamaged)?;
    let local_name = match local_names::load_in(transaction, &account) {
        Err(StoreError::Contact(ContactError::LocalNameMalformed)) => None,
        read => read?,
    };
    let trust = match correspondents::trust::load_in(transaction, &account) {
        Err(StoreError::Contact(ContactError::TrustMalformed)) => None,
        read => Some(read?),
    };
    Ok(Some(ConversationRow {
        account,
        local_name,
        trust,
        last_ms: head.last_ms,
        unread: head.unread,
        newest: record::decode(head.newest_index, stored)?,
        delivery: None,
    }))
}
