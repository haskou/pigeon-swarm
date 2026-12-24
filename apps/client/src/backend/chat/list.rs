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
//! - The walk over the pages serves the list of message requests too.

use pigeon_sdk::handle::{DEFAULT_CONTACT_LIST_PAGE_SIZE, MAX_CONTACT_LIST_PAGE_SIZE};
use pigeon_sdk::{
    AccountId, ContactAddedBy, ContactHasWritten, ContactListCursor, ContactListPageSize,
    ContactRow, Handle, lowercase_hex,
};

use super::calls::{names_of, stored};
use super::mapping::{list_fault, listed_trust, trust};
use super::session::{SharedState, key_of, number_of};
use crate::port::chat::{
    AccountHex, AccountKey, AddedBy, ContactFacts, ContactLine, ContactName, ContactPage,
    ContactsCursor, HasWritten, ListFault, Trust, shown_name,
};

/// The most times a read starts again from the first page when the list changes
/// under it. After that a first read of the rows reports the list as
/// unreadable, and the retries read their list at the next tick.
pub(super) const RESTARTS: usize = 3;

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
    let handle = stored(shared).ok_or(ListFault::Unclassified)?;
    read_contacts(shared, &handle, after, at_least).await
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

/// [`walk`] from the first page, started again when the list changes under it.
pub(super) async fn walk_from_start<C: Copy, R>(
    at_least: usize,
    mut fetch: impl AsyncFnMut(Option<C>) -> Result<Pages<C, R>, ListFault>,
) -> Result<Pages<C, R>, ListFault> {
    for _ in 0..RESTARTS {
        match walk(None, at_least, &mut fetch).await {
            Err(ListFault::Changed) => {}
            answer => return answer,
        }
    }
    Err(ListFault::Unclassified)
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
/// of the stored list, where an entry that cannot be read may be any account. No
/// node is asked.
pub(super) async fn is_contact(
    shared: &SharedState,
    handle: &Handle,
    key: AccountKey,
) -> Result<bool, ListFault> {
    let held = shared
        .borrow()
        .session
        .as_ref()
        .is_some_and(|session| session.accounts.get(&key).is_some());
    if held {
        return Ok(true);
    }
    let listed = listed(handle, key).await?;
    Ok(!matches!(listed, Listed::No))
}

/// What the whole stored list says of one account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Listed<R> {
    /// It is a contact, and this is its row.
    Row(R),
    /// It is no contact.
    No,
    /// The list cannot be read, or no row is of the account and an entry that
    /// cannot be read may be.
    NotKnown,
}

/// The account `key` in the whole stored list, never in what the session holds.
/// No node is asked.
async fn listed(handle: &Handle, key: AccountKey) -> Result<Listed<ContactRow>, ListFault> {
    let size = page_size(MAX_CONTACT_LIST_PAGE_SIZE);
    let all = walk_from_start(usize::MAX, async |cursor| {
        let page = handle
            .contact_list(cursor, size)
            .await
            .map_err(|error| list_fault(&error))?;
        Ok(Pages {
            unreadable: page.unreadable(),
            left_out: 0,
            next: page.next_cursor(),
            rows: page.into_rows(),
        })
    })
    .await?;
    Ok(found_in(all, |row| key_of(&row.account_id()) == key))
}

/// The row of the whole list `all` that `is` the one looked for.
fn found_in<C, R>(all: Pages<C, R>, is: impl Fn(&R) -> bool) -> Listed<R> {
    match all.rows.into_iter().find(is) {
        Some(row) => Listed::Row(row),
        None if all.unreadable > 0 => Listed::NotKnown,
        None => Listed::No,
    }
}

/// The contact `key` as the stored list has it now: what an add asks after the
/// library failed, for the contact can be stored all the same. The session holds
/// it then, as after an add.
pub(super) async fn stored_line(
    shared: &SharedState,
    handle: &Handle,
    key: AccountKey,
) -> Listed<ContactLine> {
    let row = match listed(handle, key).await {
        Ok(Listed::Row(row)) => row,
        Ok(Listed::No) => return Listed::No,
        Ok(Listed::NotKnown) | Err(_) => return Listed::NotKnown,
    };
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.added(key, row.account_id());
    }
    match line_of(shared, handle, &row).await {
        Ok(line) => Listed::Row(line),
        Err(_) => Listed::NotKnown,
    }
}

/// What the library keeps about how the contact `key` came to be one. A list
/// that cannot be read makes no claim.
pub(super) async fn stored_facts(handle: &Handle, key: AccountKey) -> ContactFacts {
    match listed(handle, key).await {
        Ok(Listed::Row(row)) => facts_of(row.added_by(), row.has_written()),
        Ok(Listed::No | Listed::NotKnown) | Err(_) => ContactFacts::NOT_KNOWN,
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
    account: &AccountId,
) -> Result<Option<ContactName>, ListFault> {
    let row = handle
        .contact_row(account)
        .await
        .map_err(|error| list_fault(&error))?;
    Ok(row.as_ref().and_then(username_of))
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
    let read = stored_username(handle, account).await.ok()?;
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.usernames.insert(key, read.clone());
    }
    read
}

/// The username the contact of `row` was added by.
fn username_of(row: &ContactRow) -> Option<ContactName> {
    row.username()
        .map(|username| ContactName::chosen(username.to_owned()))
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
    let signed = row.has_display_name().then(|| row.name());
    let username = username_of(row);
    {
        let mut state = shared.borrow_mut();
        let session = state.session.as_mut().ok_or(ListFault::Unclassified)?;
        session.accounts.hold(key, account);
        session.usernames.insert(key, username.clone());
        session.trusts.insert(key, shown);
    }
    let (name, chosen) = names_of(
        row.local_name(),
        shown_name(signed, username.as_ref(), &number_of(&account)),
    );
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
