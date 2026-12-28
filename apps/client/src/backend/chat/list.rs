// SPDX-License-Identifier: AGPL-3.0-only
//! The contact list of the chat port: pages of the stored list of the account
//! library, turned into the rows of the side column.
//!
//! - The library sorts and pages the list; this module only asks for pages and
//!   turns each row into a [`ContactLine`] at once. A page of the library names
//!   the contacts of the person, so none is kept: only the cursor of the page
//!   read last stays in the session, and the port hands out a ticket for it.
//! - A cursor holds while the order of the list does. One that does not is
//!   [`ListFault::Changed`], and the caller reads from the first page again.
//! - A refresh asks for at least as many rows as the person has scrolled to, so
//!   a conversation of a contact on a later page stays in its row.
//! - The username a contact was added by is the stored one, in its row and in
//!   the answer of an add ([`stored_username`]), so both show it after a
//!   restart too.
//! - A contact the library lists with changed keys gets its trust read, since
//!   the list does not say whether it was verified, and that decides whether
//!   sending is paused.
//! - The list asks no node. A contact with no name and no username is listed by
//!   its account number, the one its request showed.
//! - The walk over the pages serves the list of message requests too. A question
//!   about one account reads that account alone and walks no list, so its cost
//!   does not grow with the number of contacts.

use pigeon_sdk::handle::{DEFAULT_CONTACT_LIST_PAGE_SIZE, MAX_CONTACT_LIST_PAGE_SIZE};
use pigeon_sdk::{
    AccountId, ContactAddedBy, ContactHasWritten, ContactListCursor, ContactListPageSize,
    ContactRow, Handle, HandleError, lowercase_hex,
};

use super::calls::{names_of, of_the_open_account, reserved};
use super::mapping::{list_fault, listed_trust, trust};
use super::reserved::Reserved;
use super::session::{SharedState, key_of, number_of};
use crate::port::chat::{
    AccountHex, AccountKey, AddedBy, ChatContact, ContactFacts, ContactLine, ContactName,
    ContactPage, ContactsCursor, HasWritten, ListFault, Trust, shown_name,
};

/// The most times a read starts again from the first page when the list changes
/// under it: four reads in all.
const RESTARTS: usize = 3;

/// Rows read, the counts of the entries with no row, and where the next page
/// starts, as the cursor `C` of the page source says.
pub(super) struct Pages<C, R = ContactLine> {
    /// The rows, in the order of the list.
    pub(super) rows: Vec<R>,
    /// How many entries of the whole list cannot be read.
    pub(super) unreadable: usize,
    /// How many entries of the pages read have no row because their contact
    /// cannot be read. They are not in `unreadable`.
    pub(super) left_out: usize,
    /// Where the next page starts; `None` at the end of the list.
    pub(super) next: Option<C>,
}

/// The port call `contacts`.
pub(super) async fn contacts(
    shared: &SharedState,
    after: Option<ContactsCursor>,
    at_least: usize,
) -> Result<ContactPage, ListFault> {
    of_the_open_account(shared, ListFault::Closed, async |handle| {
        read_contacts(shared, &handle, after, at_least).await
    })
    .await
}

/// The page after `after`, or the list from its first page up to at least
/// `at_least` rows.
pub(super) async fn read_contacts(
    shared: &SharedState,
    handle: &Handle,
    after: Option<ContactsCursor>,
    at_least: usize,
) -> Result<ContactPage, ListFault> {
    let size = page_size(at_least);
    let mut fetch = async |cursor| page_of(shared, handle, cursor, size).await;
    let read = match after {
        Some(ticket) => {
            let cursor = held_cursor(shared, ticket).ok_or(ListFault::Changed)?;
            walk(Some(cursor), 0, &mut fetch).await?
        }
        None => walk_from_start(at_least, &mut fetch).await?,
    };
    Ok(ContactPage {
        rows: read.rows,
        unreadable: read.unreadable,
        more: keep_cursor(shared, read.next),
    })
}

/// The pages from `cursor` on, until `at_least` rows are read or the list
/// ends; always one page at least.
pub(super) async fn walk<C: Copy, R>(
    mut cursor: Option<C>,
    at_least: usize,
    mut fetch: impl AsyncFnMut(Option<C>) -> Result<Pages<C, R>, ListFault>,
) -> Result<Pages<C, R>, ListFault> {
    let mut rows = Vec::new();
    let mut left_out = 0;
    loop {
        let page = fetch(cursor).await?;
        rows.extend(page.rows);
        left_out += page.left_out;
        match page.next {
            Some(next) if rows.len() < at_least => cursor = Some(next),
            next => {
                return Ok(Pages {
                    rows,
                    unreadable: page.unreadable,
                    left_out,
                    next,
                });
            }
        }
    }
}

/// What `read` of a list came to, started again from the first page while the
/// list `changed` under it. After [`RESTARTS`] new starts the last answer stands.
pub(super) async fn from_the_first_page<T, E>(
    mut read: impl AsyncFnMut() -> Result<T, E>,
    changed: impl Fn(&E) -> bool,
) -> Result<T, E> {
    let mut restarts = 0;
    loop {
        match read().await {
            Err(error) if restarts < RESTARTS && changed(&error) => restarts += 1,
            answer => return answer,
        }
    }
}

/// [`walk`] from the first page, started again when the list changes under it. A
/// list that never stands still is one that cannot be read.
pub(super) async fn walk_from_start<C: Copy, R>(
    at_least: usize,
    mut fetch: impl AsyncFnMut(Option<C>) -> Result<Pages<C, R>, ListFault>,
) -> Result<Pages<C, R>, ListFault> {
    let changed = |fault: &ListFault| *fault == ListFault::Changed;
    from_the_first_page(async || walk(None, at_least, &mut fetch).await, changed)
        .await
        .map_err(|fault| match fault {
            ListFault::Changed => ListFault::Unclassified,
            other => other,
        })
}

/// The page of the library at `cursor`, as lines.
async fn page_of(
    shared: &SharedState,
    handle: &Handle,
    cursor: Option<ContactListCursor>,
    size: ContactListPageSize,
) -> Result<Pages<ContactListCursor>, ListFault> {
    let page = handle
        .contact_list(cursor, size)
        .await
        .map_err(|error| list_fault(&error))?;
    let unreadable = page.unreadable();
    let next = page.next_cursor();
    let mut rows = Vec::new();
    for row in page.into_rows() {
        rows.push(line_of(shared, handle, &row).await?);
    }
    Ok(Pages {
        rows,
        unreadable,
        left_out: 0,
        next,
    })
}

/// Whether the account `key` may be a contact: one the session holds, else one
/// the store holds, where an account that cannot be read may be one. No node is
/// asked.
pub(super) async fn is_contact(shared: &SharedState, handle: &Handle, key: AccountKey) -> bool {
    let held = shared
        .borrow()
        .session
        .as_ref()
        .is_some_and(|session| session.accounts.get(&key).is_some());
    held || row_of_key(handle, key).await.may_be_contact()
}

/// What the store says of one account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Listed<R> {
    /// It is a contact, and this is its row.
    Row(R),
    /// It is no contact.
    No,
    /// It cannot be read, so it may be a contact.
    NotKnown,
}

impl<R> Listed<R> {
    /// Whether the account is a contact, or may be one.
    const fn may_be_contact(&self) -> bool {
        match self {
            Self::Row(_) | Self::NotKnown => true,
            Self::No => false,
        }
    }
}

/// The account that the store holds for the bytes `claim` of a card, of an entry
/// or of a key: a contact, the sender of a message request, or a person who is
/// neither. No node is asked.
pub(super) async fn held_account(
    handle: &Handle,
    claim: &[u8; 32],
) -> Result<Option<AccountId>, HandleError> {
    handle.held_account_of_claim(claim).await
}

/// The stored row of the account `key`, never what the session holds. No node is
/// asked.
async fn row_of_key(handle: &Handle, key: AccountKey) -> Listed<ContactRow> {
    let held = held_account(handle, key.bytes()).await;
    row_of_held(held, async |account| contact_row(handle, &account).await).await
}

/// The answer of `row` for the account that the store holds, as the read `held`
/// says. With no account there is no contact, and `row` is not asked.
async fn row_of_held<A, R, E>(
    held: Result<Option<A>, E>,
    row: impl AsyncFnOnce(A) -> Listed<R>,
) -> Listed<R> {
    match held {
        Ok(Some(account)) => row(account).await,
        Ok(None) => Listed::No,
        Err(_) => Listed::NotKnown,
    }
}

/// The stored row of the one contact `account`. No node is asked.
pub(super) async fn contact_row(handle: &Handle, account: &AccountId) -> Listed<ContactRow> {
    one_row(handle.contact_row(account).await)
}

/// What the read `one` of a single contact says of it. A contact that cannot be
/// read is an error of the library, and never no contact.
fn one_row<R, E>(one: Result<Option<R>, E>) -> Listed<R> {
    match one {
        Ok(Some(row)) => Listed::Row(row),
        Ok(None) => Listed::No,
        Err(_) => Listed::NotKnown,
    }
}

/// The contact `key` as the store has it now: what an add asks after the library
/// failed, for the contact can be stored all the same. The session holds
/// it then, as after an add.
pub(super) async fn stored_line(
    shared: &SharedState,
    handle: &Handle,
    key: AccountKey,
) -> Listed<ContactLine> {
    let row = match row_of_key(handle, key).await {
        Listed::Row(row) => row,
        Listed::No => return Listed::No,
        Listed::NotKnown => return Listed::NotKnown,
    };
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.added(key, row.account_id());
    }
    match line_of(shared, handle, &row).await {
        Ok(line) => Listed::Row(line),
        Err(_) => Listed::NotKnown,
    }
}

/// The contact `account` of a chat, as the library has it now, wherever it stands
/// in the list.
pub(super) async fn chat_contact(handle: &Handle, account: &AccountId) -> ChatContact {
    match contact_row(handle, account).await {
        Listed::Row(row) => ChatContact::Held(facts_of(row.added_by(), row.has_written())),
        Listed::No => ChatContact::NoContact,
        Listed::NotKnown => ChatContact::NotKnown,
    }
}

/// What the library keeps about how the contact `account` came to be one. One
/// that cannot be read makes no claim.
pub(super) async fn stored_facts(handle: &Handle, account: &AccountId) -> ContactFacts {
    match chat_contact(handle, account).await {
        ChatContact::Held(facts) => facts,
        ChatContact::NoContact | ChatContact::NotKnown => ContactFacts::NOT_KNOWN,
    }
}

/// The two facts of a row of the library, one state for each of its own.
const fn facts_of(added_by: ContactAddedBy, has_written: ContactHasWritten) -> ContactFacts {
    ContactFacts {
        added_by: match added_by {
            ContactAddedBy::Card => AddedBy::Card,
            ContactAddedBy::Username => AddedBy::Username,
            ContactAddedBy::Request => AddedBy::Request,
            ContactAddedBy::NotKnown => AddedBy::NotKnown,
        },
        has_written: match has_written {
            ContactHasWritten::Yes => HasWritten::Yes,
            ContactHasWritten::NoneStored => HasWritten::NoneStored,
            ContactHasWritten::NotKnown => HasWritten::NotKnown,
        },
    }
}

/// The username the contact `account` was added by, as its row gives it: one
/// read of that contact, however long the list is.
pub(super) async fn stored_username(
    handle: &Handle,
    reserved: &Reserved,
    account: &AccountId,
) -> Result<Option<ContactName>, ListFault> {
    let row = handle
        .contact_row(account)
        .await
        .map_err(|error| list_fault(&error))?;
    Ok(row.as_ref().and_then(|row| username_of(row, reserved)))
}

/// The username the contact `account` was added by: the one the session keeps
/// from an earlier read, else the stored one, which it keeps then.
/// A read that fails gives none and keeps nothing, so the next row of the
/// contact asks again.
pub(super) async fn known_username(
    shared: &SharedState,
    handle: &Handle,
    account: &AccountId,
) -> Option<ContactName> {
    let key = key_of(account);
    let known = shared
        .borrow()
        .session
        .as_ref()
        .and_then(|session| session.usernames.get(&key).cloned());
    if let Some(known) = known {
        return known;
    }
    let read = stored_username(handle, &reserved(shared)?, account)
        .await
        .ok()?;
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.usernames.insert(key, read.clone());
    }
    read
}

/// The username the contact of `row` was added by.
fn username_of(row: &ContactRow, reserved: &Reserved) -> Option<ContactName> {
    row.username()
        .map(|username| reserved.chosen(username, &row.account_number()))
}

/// The name that `row` shows, and the one the contact chose when that is its
/// alias.
pub(super) fn names_shown(
    row: &ContactRow,
    reserved: &Reserved,
) -> (ContactName, Option<ContactName>) {
    let signed = row.has_display_name().then(|| row.name());
    let account = row.account_id();
    let make = |text: &str| reserved.chosen(text, &row.account_number());
    let username = username_of(row, reserved);
    let known = shown_name(signed, make, username.as_ref(), &number_of(&account));
    names_of(row.local_name(), known)
}

/// The size of a page that reaches `at_least` rows in as few reads as the
/// library allows: every read checks the whole list, whatever its size.
fn page_size(at_least: usize) -> ContactListPageSize {
    ContactListPageSize::new(
        at_least.clamp(DEFAULT_CONTACT_LIST_PAGE_SIZE, MAX_CONTACT_LIST_PAGE_SIZE),
    )
    .unwrap_or_default()
}

/// The line of a listed contact. The account is held under its key, so the
/// calls that take the key find it. A closed account fails the list.
async fn line_of(
    shared: &SharedState,
    handle: &Handle,
    row: &ContactRow,
) -> Result<ContactLine, ListFault> {
    let account = row.account_id();
    let key = key_of(&account);
    let hex = lowercase_hex(account.as_bytes());
    let shown = match listed_trust(row.trust()) {
        Some(trust) => trust,
        None => read_trust(handle, &account).await?,
    };
    let reserved = reserved(shared).ok_or(ListFault::Closed)?;
    let username = username_of(row, &reserved);
    {
        let mut state = shared.borrow_mut();
        let session = state.session.as_mut().ok_or(ListFault::Closed)?;
        session.accounts.hold(key, account);
        session.usernames.insert(key, username);
        session.trusts.insert(key, shown);
    }
    let (name, chosen) = names_shown(row, &reserved);
    Ok(ContactLine {
        account: key,
        name,
        hex: AccountHex::new(hex),
        number: number_of(&account),
        trust: shown,
        facts: facts_of(row.added_by(), row.has_written()),
        chosen,
    })
}

/// The trust of one contact, read for it: for one whose keys changed, and for
/// the contact of a chat. A trust that cannot be read pauses sending: the safe
/// side.
pub(super) async fn read_trust(handle: &Handle, account: &AccountId) -> Result<Trust, ListFault> {
    match handle.contact_trust(account).await {
        Ok(read) => Ok(trust(Some(read))),
        Err(error) => match list_fault(&error) {
            ListFault::Closed => Err(ListFault::Closed),
            ListFault::Changed | ListFault::Store | ListFault::Unclassified => Ok(trust(None)),
        },
    }
}

/// Keeps `next`, where the next page starts, and gives the cursor the port
/// hands out for it; `None` when the list ended.
fn keep_cursor(shared: &SharedState, next: Option<ContactListCursor>) -> Option<ContactsCursor> {
    let mut state = shared.borrow_mut();
    let session = state.session.as_mut()?;
    session.list_cursors.keep(next)
}

/// The cursor of the library behind the cursor `ticket`, when it is the newest.
fn held_cursor(shared: &SharedState, ticket: ContactsCursor) -> Option<ContactListCursor> {
    shared.borrow().session.as_ref()?.list_cursors.get(ticket)
}

#[cfg(test)]
mod tests;
