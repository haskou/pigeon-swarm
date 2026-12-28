// SPDX-License-Identifier: AGPL-3.0-only
//! The list of chats of the chat port: pages of the conversations of the
//! account library, turned into the rows of the side column.
//!
//! - The library orders and pages the list and cuts the preview. Its row names
//!   an account and nothing else of the contact, so this module reads the
//!   names and the trust of each contact of the page.
//! - No page of the contact list is read for a page of chats: one read of that
//!   list checks the signatures of every contact, and the chats are read again
//!   after each message. A username the session does not know yet is one read of
//!   that contact.
//! - The state of an own newest message is folded by the rule of the
//!   conversation, from the copies the page gives. The message is followed
//!   while that state can still change, so the list hears of the change.
//! - A chat whose contact cannot be read has no row, and the page counts it.
//! - Cursors, restarts and the rows of a refresh are as in the contact list.
//! - The contacts with a message that was not sent are read before the first
//!   page, with no text: they are on any page of the list, or on none.

use pigeon_sdk::handle::{
    ConversationListCursor, ConversationListPageSize, ConversationRow, HistoryDirection,
    PreviewLength,
};
use pigeon_sdk::{AccountId, Handle, LocalContactName, lowercase_hex};

use super::calls::{name_of, names_of, of_the_open_account, reserved};
use super::delivery::newest_state;
use super::list::{Pages, known_username, read_trust, walk, walk_from_start};
use super::mapping::list_fault;
use super::session::{SharedState, key_of, number_of};
use super::talk::follow_newest;
use crate::port::chat::{
    AccountHex, ChatPage, ChatRowLine, ContactFacts, ContactLine, ContactsCursor, Direction,
    LastMessage, ListFault, MessageText,
};

/// The port call `chats`. It reads the profile only, so it serves the account of
/// a removed device too.
pub(super) async fn chats(
    shared: &SharedState,
    after: Option<ContactsCursor>,
    at_least: usize,
) -> Result<ChatPage, ListFault> {
    of_the_open_account(shared, ListFault::Closed, async |handle| {
        read_chats(shared, &handle, after, at_least).await
    })
    .await
}

/// The page after `after`, or the list from its first page up to at least
/// `at_least` rows.
pub(super) async fn read_chats(
    shared: &SharedState,
    handle: &Handle,
    after: Option<ContactsCursor>,
    at_least: usize,
) -> Result<ChatPage, ListFault> {
    let unsent = match after {
        None => with_unsent(shared, handle).await?,
        Some(_) => Vec::new(),
    };
    let mut fetch = async |cursor| page_of(shared, handle, cursor).await;
    let read = match after {
        Some(ticket) => {
            let cursor = held_cursor(shared, ticket).ok_or(ListFault::Changed)?;
            walk(Some(cursor), 0, &mut fetch).await?
        }
        None => walk_from_start(at_least, &mut fetch).await?,
    };
    Ok(answer_of(read, unsent, |next| keep_cursor(shared, next)))
}

/// What the port answers for the pages `read`: the rows, how many chats have
/// none, and the contacts `unsent` with a message that was not sent. `keep` gives
/// the cursor of the port for the next page.
fn answer_of<C>(
    read: Pages<C, ChatRowLine>,
    unsent: Vec<ContactLine>,
    keep: impl FnOnce(Option<C>) -> Option<ContactsCursor>,
) -> ChatPage {
    // Named one by one: a new count of `Pages` cannot be left behind here.
    let Pages {
        rows,
        unreadable,
        left_out,
        next,
    } = read;
    ChatPage {
        rows,
        unreadable: unreadable + left_out,
        more: keep(next),
        unsent,
    }
}

/// The contacts with a message that was not sent. An account whose contact does
/// not read back is no row: the contact list counts it.
async fn with_unsent(shared: &SharedState, handle: &Handle) -> Result<Vec<ContactLine>, ListFault> {
    let read = handle
        .accounts_with_unsent()
        .await
        .map_err(|error| list_fault(&error))?;
    let mut contacts = Vec::new();
    for account in read.accounts() {
        contacts.push(contact_of(shared, handle, account).await?);
    }
    Ok(contacts)
}

/// The page of the library at `cursor`, as rows.
async fn page_of(
    shared: &SharedState,
    handle: &Handle,
    cursor: Option<ConversationListCursor>,
) -> Result<Pages<ConversationListCursor, ChatRowLine>, ListFault> {
    let page = handle
        .conversations(
            cursor,
            ConversationListPageSize::default(),
            PreviewLength::default(),
        )
        .await
        .map_err(|error| list_fault(&error))?;
    let (next, left_out) = (page.next_cursor(), page.left_out());
    let mut rows = Vec::new();
    for row in page.into_rows() {
        rows.push(row_of(shared, handle, row).await?);
    }
    Ok(Pages {
        rows,
        unreadable: 0,
        left_out,
        next,
    })
}

/// The row of the conversation `row`.
async fn row_of(
    shared: &SharedState,
    handle: &Handle,
    row: ConversationRow,
) -> Result<ChatRowLine, ListFault> {
    let contact = contact_of(shared, handle, &row.account_id()).await?;
    let direction = match row.direction() {
        HistoryDirection::Sent => Direction::Sent,
        HistoryDirection::Received => Direction::Received,
    };
    let delivery = match row.delivery() {
        Some(answer) => {
            let (state, unfollowed) = newest_state(shared, &contact, answer.as_ref().ok());
            let followed = if unfollowed {
                follow_newest(shared, handle, contact.account).await
            } else {
                None
            };
            Some(followed.unwrap_or(state))
        }
        None => None,
    };
    let (time_ms, cut, unread) = (row.time_ms(), row.preview_is_cut(), row.unread());
    // The library gives strict UTF-8; a byte that is not would show as U+FFFD.
    let preview = MessageText::new(String::from_utf8_lossy(&row.into_preview()).into_owned());
    Ok(ChatRowLine {
        contact,
        last: LastMessage {
            time_ms,
            direction,
            preview,
            cut,
            delivery,
        },
        unread,
    })
}

/// The contact `account`, named as the contact list names it.
/// The account is held under its key, so the calls that take the key find it.
/// A name that cannot be read is none. The library says how a contact was added
/// in its contact list only.
async fn contact_of(
    shared: &SharedState,
    handle: &Handle,
    account: &AccountId,
) -> Result<ContactLine, ListFault> {
    let key = key_of(account);
    let hex = lowercase_hex(account.as_bytes());
    let trust = read_trust(handle, account).await?;
    let local = handle.contact_local_name(account).await.ok().flatten();
    let reserved = reserved(shared).ok_or(ListFault::Closed)?;
    let username = async || known_username(shared, handle, account).await;
    let known = name_of(handle, &reserved, account, username).await;
    {
        let mut state = shared.borrow_mut();
        let session = state.session.as_mut().ok_or(ListFault::Closed)?;
        session.accounts.hold(key, *account);
        session.trusts.insert(key, trust);
    }
    let (name, chosen) = names_of(local.as_ref().map(LocalContactName::as_str), known);
    Ok(ContactLine {
        account: key,
        name,
        hex: AccountHex::new(hex),
        number: number_of(account),
        trust,
        facts: ContactFacts::NOT_KNOWN,
        chosen,
    })
}

/// Keeps `next`, where the next page starts, and gives the cursor the port
/// hands out for it; `None` when the list ended.
fn keep_cursor(
    shared: &SharedState,
    next: Option<ConversationListCursor>,
) -> Option<ContactsCursor> {
    let mut state = shared.borrow_mut();
    let session = state.session.as_mut()?;
    session.chat_cursors.keep(next)
}

/// The cursor of the library behind the cursor `ticket`, when it is the newest.
fn held_cursor(shared: &SharedState, ticket: ContactsCursor) -> Option<ConversationListCursor> {
    shared.borrow().session.as_ref()?.chat_cursors.get(ticket)
}

#[cfg(test)]
mod tests;
