// SPDX-License-Identifier: AGPL-3.0-only
//! The list of the open message requests, one page of it in one transaction (ADR 0021 section 2.7):
//! the order of every request by the time it was first seen, and who the requests of one page are.
//! A request is an account with a head and no correspondent record; an account that has both is
//! accepted and is no request.
//!
//! The order needs the heads alone, so a contact is read for the requests of the page and for no
//! other, and no device key of it is checked. A record that does not read back is counted, never
//! read as "no request": a damaged head or correspondent record has no place in the order and is
//! counted for the whole list, and a damaged contact keeps its place and is counted on its page.
//!
//! Every request that a delete can be asked for has a [`RequestName`], which only this list makes: a
//! row gives the one of its request, and the page gives the ones of the damaged heads.

use std::cmp::Ordering;

use pigeon_core::message_requests::AccountBytes;

use super::{RequestHead, names};
use crate::contacts::{self, ContactIdentity};
use crate::correspondents;
use crate::database::{RawRecords, Transaction};
use crate::error::{ContactError, MessageRequestError, StoreError};

/// The most requests one page of the list holds: the size that was measured (ADR 0028 section
/// 2.10).
pub const REQUEST_PAGE_ROWS: usize = 16;

/// What the list calls one request, so that a delete removes that one and no other: its account and
/// the time it was first seen, or that its head did not read back. A request of the account
/// first seen in another second has another name. No `Debug`: it names a stranger of the user.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RequestName {
    account: AccountBytes,
    /// The unix seconds of the head; `None` for a head that does not read back.
    first_seen: Option<u64>,
}

impl RequestName {
    /// The name of the request of `account` whose head is stored as `head`.
    pub(super) fn of_stored(account: AccountBytes, head: &[u8]) -> Self {
        Self {
            account,
            first_seen: RequestHead::decode(head).ok().map(|head| head.first_seen()),
        }
    }
}

/// One open request of a page: its head and who its contact is. No `Debug`: it names a stranger
/// of the user.
pub struct RequestRow {
    head: RequestHead,
    contact: ContactIdentity,
}

impl RequestRow {
    /// The name of the request.
    #[must_use]
    pub fn name(&self) -> RequestName {
        RequestName {
            account: *self.contact.account_id().as_bytes(),
            first_seen: Some(self.head.first_seen()),
        }
    }

    /// The head of the request.
    #[must_use]
    pub const fn head(&self) -> &RequestHead {
        &self.head
    }

    /// Who the stored contact of the request is, read with no signature check.
    #[must_use]
    pub const fn contact(&self) -> &ContactIdentity {
        &self.contact
    }
}

/// The requests of one page, the order of the whole list and what does not read back. No `Debug`:
/// it names strangers of the user.
pub struct RequestPage {
    order: Vec<AccountBytes>,
    rows: Vec<RequestRow>,
    left_out: usize,
    unreadable: usize,
    damaged_heads: Vec<RequestName>,
}

impl RequestPage {
    /// The requests of the page, in the order of the list.
    #[must_use]
    pub fn rows(&self) -> &[RequestRow] {
        &self.rows
    }

    /// How many requests of this page have a place in the order and no row, because their contact
    /// is missing, does not read back or stands beside a tombstone.
    #[must_use]
    pub const fn left_out(&self) -> usize {
        self.left_out
    }

    /// How many heads of the whole list have no place in the order: a name that is not the one
    /// computed from an account, a head that is not canonical, or an account whose correspondent
    /// record does not read back.
    #[must_use]
    pub const fn unreadable(&self) -> usize {
        self.unreadable
    }

    /// The requests of the whole list whose head does not read back, of the accounts that have no
    /// correspondent record: the ones among [`RequestPage::unreadable`] that a delete can be asked
    /// for. Their contacts are not read, so the delete finds out whether each can be removed.
    #[must_use]
    pub fn damaged_heads(&self) -> &[RequestName] {
        &self.damaged_heads
    }

    /// The accounts of every open request, in the order of the list, moved out: what tells a
    /// caller that two reads saw one order.
    #[must_use]
    pub fn into_order(self) -> Vec<AccountBytes> {
        self.order
    }
}

/// The heads of the open requests, how many heads did not read back and which of those are
/// requests: what both the list of requests and the order of the conversations start from. No
/// contact is read.
struct OpenHeads {
    heads: Vec<(AccountBytes, RequestHead)>,
    unreadable: usize,
    damaged: Vec<RequestName>,
}

/// Reads every head name inside `transaction`: an account with a correspondent record is left out
/// (it is accepted), and a name, a head or a correspondent record that does not read back is
/// counted. A damaged head is a request only when its account has no correspondent record at all.
fn open_heads_in(transaction: &Transaction<'_>) -> Result<OpenHeads, StoreError> {
    let mut heads = Vec::new();
    let mut unreadable = 0;
    let mut damaged = Vec::new();
    for name in transaction.names_with_prefix(names::HEAD_PREFIX)? {
        let Some(account) = names::parse_head(&name) else {
            unreadable += 1;
            continue;
        };
        let Some(stored) = transaction.get(&name)? else {
            continue;
        };
        let accepted = match correspondents::contains_bytes_in(transaction, &account) {
            Ok(accepted) => Some(accepted),
            Err(StoreError::Contact(ContactError::CorrespondentMalformed)) => None,
            Err(other) => return Err(other),
        };
        match (RequestHead::decode(&stored), accepted) {
            (Ok(head), Some(false)) => heads.push((account, head)),
            (Ok(_), Some(true)) => {}
            (Err(_), Some(false)) => {
                unreadable += 1;
                damaged.push(RequestName {
                    account,
                    first_seen: None,
                });
            }
            (Ok(_), None) | (Err(_), Some(true) | None) => unreadable += 1,
        }
    }
    Ok(OpenHeads {
        heads,
        unreadable,
        damaged,
    })
}

/// The accounts of the open requests, as their head names give them, ascending, with no contact
/// read: a head that reads back, no correspondent record. The cheap read that the order of the
/// conversations needs; a request whose contact does not read back is in it.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn open_accounts_in(transaction: &Transaction<'_>) -> Result<Vec<AccountBytes>, StoreError> {
    Ok(open_heads_in(transaction)?
        .heads
        .into_iter()
        .map(|(account, _)| account)
        .collect())
}

/// The order of the list: the request first seen last comes first, the account bytes among equal
/// times. Total, because no two heads name one account.
fn by_newest_first(
    (first, first_head): &(AccountBytes, RequestHead),
    (second, second_head): &(AccountBytes, RequestHead),
) -> Ordering {
    second_head
        .first_seen()
        .cmp(&first_head.first_seen())
        .then_with(|| first.cmp(second))
}

/// The open requests, newest first, and the rows of the page that starts at position `start` and
/// holds at most `size` of them. A `start` past the end is an empty page. The contacts of the
/// other pages are not read. A row shows no device key, so a contact whose only fault is one that
/// is not canonical is listed; accepting it refuses it.
///
/// # Errors
///
/// [`MessageRequestError::PageSizeOutOfRange`] for a `size` of 0 or above [`REQUEST_PAGE_ROWS`],
/// before anything is read; [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn page_in(
    transaction: &Transaction<'_>,
    start: usize,
    size: usize,
) -> Result<RequestPage, StoreError> {
    if size == 0 || size > REQUEST_PAGE_ROWS {
        return Err(MessageRequestError::PageSizeOutOfRange.into());
    }
    let OpenHeads {
        mut heads,
        unreadable,
        damaged,
    } = open_heads_in(transaction)?;
    heads.sort_unstable_by(by_newest_first);
    let mut rows = Vec::new();
    let mut left_out = 0;
    for (account, head) in heads.iter().skip(start).take(size) {
        match contacts::identity_of_claim_in(transaction, account) {
            Ok(Some(contact)) => rows.push(RequestRow {
                head: *head,
                contact,
            }),
            Ok(None)
            | Err(StoreError::Contact(
                ContactError::ContactMalformed | ContactError::ContactTombstoneMalformed,
            )) => left_out += 1,
            Err(other) => return Err(other),
        }
    }
    Ok(RequestPage {
        order: heads.into_iter().map(|(account, _)| account).collect(),
        rows,
        left_out,
        unreadable,
        damaged_heads: damaged,
    })
}
