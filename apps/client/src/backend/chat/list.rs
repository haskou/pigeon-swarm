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
//! - The username a contact was added by comes from the stored list alone, for
//!   its row and for the answer of an add ([`stored_username`]), so both show it
//!   after a restart too.
//! - A contact the library lists with changed keys gets its trust read, since
//!   the list does not say whether it was verified, and that decides whether
//!   sending is paused. A contact with no card of its own is held only: this
//!   session holds the card of the contacts it added from a pasted card and
//!   writes to those at their card; any other contact is written to through
//!   the introduction queue (see `route_of`).
//! - The walk over the pages serves the list of message requests too.

use pigeon_sdk::handle::{DEFAULT_CONTACT_LIST_PAGE_SIZE, MAX_CONTACT_LIST_PAGE_SIZE};
use pigeon_sdk::{
    AccountId, ContactListCursor, ContactListPageSize, ContactRow, Handle, lowercase_hex,
};

use super::calls::{names_of, stored};
use super::mapping::{list_fault, listed_trust, trust};
use super::session::{SharedState, key_of, route_of};
use crate::port::chat::{
    AccountHex, ContactLine, ContactName, ContactPage, ContactsCursor, ListFault, Trust, shown_name,
};

/// The most times a read starts again from the first page when the list changes
/// under it. After that a first read of the rows reports the list as
/// unreadable, a read of one username says that it changed, and the retries
/// read their list at the next tick.
pub(super) const RESTARTS: usize = 3;

/// Rows read, the count of unreadable entries of the list, and where the next
/// page starts, as the cursor `C` of the page source says.
pub(super) struct Pages<C, R = ContactLine> {
    /// The rows, in the order of the list.
    pub(super) rows: Vec<R>,
    /// How many entries of the whole list cannot be read.
    pub(super) unreadable: usize,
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
    loop {
        let page = fetch(cursor).await?;
        rows.extend(page.rows);
        match page.next {
            Some(next) if rows.len() < at_least => cursor = Some(next),
            next => {
                return Ok(Pages {
                    rows,
                    unreadable: page.unreadable,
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
        next,
    })
}

/// Where a contact is in the list, as one page of it says.
enum Place<C> {
    /// On the page, with the username it was added by, if any.
    Here(Option<ContactName>),
    /// Not on the page; the next one starts at the cursor.
    Later(C),
    /// Not in the list.
    Nowhere,
}

/// The username the contact `account` was added by, as the library stores it.
/// The library gives it in the list alone, so this reads pages until the one
/// that holds the contact.
pub(super) async fn stored_username(
    handle: &Handle,
    account: &AccountId,
) -> Result<Option<ContactName>, ListFault> {
    let size = page_size(MAX_CONTACT_LIST_PAGE_SIZE);
    username_in(async |cursor| {
        let page = handle
            .contact_list(cursor, size)
            .await
            .map_err(|error| list_fault(&error))?;
        let row = page.rows().iter().find(|row| row.account_id() == *account);
        Ok(match (row, page.next_cursor()) {
            (Some(row), _) => Place::Here(username_of(row)),
            (None, Some(next)) => Place::Later(next),
            (None, None) => Place::Nowhere,
        })
    })
    .await
}

/// The username the contact `account` was added by: the one the session keeps
/// from an earlier read of the list, else the stored one, which it keeps then.
/// A list that cannot be read gives none and keeps nothing, so the next row of
/// the contact asks again.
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

/// The username on the page that holds the contact, started again from the
/// first page when the list changes under the read.
async fn username_in<C>(
    mut fetch: impl AsyncFnMut(Option<C>) -> Result<Place<C>, ListFault>,
) -> Result<Option<ContactName>, ListFault> {
    let mut cursor = None;
    let mut restarts = 0;
    loop {
        match fetch(cursor).await {
            Ok(Place::Here(username)) => return Ok(username),
            Ok(Place::Later(next)) => cursor = Some(next),
            Err(ListFault::Changed) if restarts < RESTARTS => {
                restarts += 1;
                cursor = None;
            }
            Ok(Place::Nowhere) => return Ok(None),
            Err(fault) => return Err(fault),
        }
    }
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
    }
    let (name, chosen) = names_of(
        row.local_name(),
        shown_name(signed, username.as_ref(), &hex),
    );
    Ok(ContactLine {
        account: key,
        name,
        hex: AccountHex::new(hex),
        trust: shown,
        route: route_of(shared, key),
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
