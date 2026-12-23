// SPDX-License-Identifier: AGPL-3.0-only
//! The list of the open message requests, read in one transaction (ADR 0021 section 2.7): the
//! heads that read back, the account each one names and when it was first seen. A request is an
//! account with a head and no correspondent record; an account that has both is accepted and is
//! no request. The account of a request is the one its stored contact names, as for a removal. A
//! record that does not read back is counted, never read as "no request".

use pigeon_core::message_requests::AccountBytes;
use pigeon_crypto::account::AccountId;

use super::{RequestHead, names};
use crate::database::{RawRecords, Transaction};
use crate::error::{ContactError, StoreError};
use crate::{contacts, correspondents};

/// One open request: the account and its head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListedRequest {
    account: AccountId,
    head: RequestHead,
}

impl ListedRequest {
    /// The account of the request.
    #[must_use]
    pub const fn account(&self) -> &AccountId {
        &self.account
    }

    /// The head of the request.
    #[must_use]
    pub const fn head(&self) -> &RequestHead {
        &self.head
    }
}

/// The open requests of the profile, in the order of their head names, and how many heads could
/// not be listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestListing {
    requests: Vec<ListedRequest>,
    unreadable: usize,
}

impl RequestListing {
    /// The open requests, ascending by the bytes of their account.
    #[must_use]
    pub fn requests(&self) -> &[ListedRequest] {
        &self.requests
    }

    /// The requests moved out, ascending by the bytes of their account.
    #[must_use]
    pub fn into_requests(self) -> Vec<ListedRequest> {
        self.requests
    }

    /// How many heads were left out: a name that is not the one computed from an account, a head
    /// that is not canonical, a contact that is missing or does not read back, or an account whose
    /// correspondent record does not read back.
    #[must_use]
    pub const fn unreadable(&self) -> usize {
        self.unreadable
    }
}

/// The heads of the open requests and how many heads did not read back: what both the list of
/// requests and the order of the conversations start from. No contact is read.
struct OpenHeads {
    heads: Vec<(AccountBytes, RequestHead)>,
    unreadable: usize,
}

/// Reads every head name inside `transaction`: an account with a correspondent record is left out
/// (it is accepted), and a name, a head or a correspondent record that does not read back is
/// counted.
fn open_heads_in(transaction: &Transaction<'_>) -> Result<OpenHeads, StoreError> {
    let mut heads = Vec::new();
    let mut unreadable = 0;
    for name in transaction.names_with_prefix(names::HEAD_PREFIX)? {
        let Some(account) = names::parse_head(&name) else {
            unreadable += 1;
            continue;
        };
        let Some(stored) = transaction.get(&name)? else {
            continue;
        };
        let Ok(head) = RequestHead::decode(&stored) else {
            unreadable += 1;
            continue;
        };
        match correspondents::contains_bytes_in(transaction, &account) {
            Ok(false) => heads.push((account, head)),
            Ok(true) => {}
            Err(StoreError::Contact(ContactError::CorrespondentMalformed)) => unreadable += 1,
            Err(other) => return Err(other),
        }
    }
    Ok(OpenHeads { heads, unreadable })
}

/// The accounts of the open requests, as their head names give them, ascending, with no contact
/// read: a head that reads back, no correspondent record. The cheap read that the order of the
/// conversations needs; a request whose contact does not read back is in it, and
/// [`listing_in`] counts that one as unreadable.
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

/// Lists the open requests inside `transaction`: every head name is read, an account with a
/// correspondent record is left out (it is accepted), and a head or a record that does not read
/// back is counted in [`RequestListing::unreadable`].
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn listing_in(transaction: &Transaction<'_>) -> Result<RequestListing, StoreError> {
    let open = open_heads_in(transaction)?;
    let mut unreadable = open.unreadable;
    let mut requests = Vec::new();
    for (account, head) in open.heads {
        match contacts::account_of_claim_in(transaction, &account) {
            Ok(Some(account)) => requests.push(ListedRequest { account, head }),
            Ok(None) | Err(StoreError::Contact(ContactError::ContactMalformed)) => unreadable += 1,
            Err(other) => return Err(other),
        }
    }
    Ok(RequestListing {
        requests,
        unreadable,
    })
}
