// SPDX-License-Identifier: AGPL-3.0-only
//! The removal of message requests: the one body that an eviction and the delete the user asks
//! for share, and the delete of one request or of all of them (ADR 0021 section 2.7, ADR 0028
//! section 2.6).
//!
//! A request is removed by [`remove_request_in`]: it reads what the removal needs, every read
//! before the first write, so a request that does not read back is refused with nothing removed,
//! then removes every family of the account through `contact_removal.rs`. A delete the user asks
//! for goes through the same body as an eviction and has no second removal path: the tombstone
//! comes back only where the head says the request removed one, and the seen message ids stay.
//! The delete of all requests runs in the caller's transaction, so the removal of every request
//! and the skip of the ones that cannot be removed are one commit.

use pigeon_core::message_requests::AccountBytes;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_crypto::account::AccountId;

use super::{RequestHead, names};
use crate::contact_removal::{Removal, remove_account_in};
use crate::database::{RawRecords, Transaction};
use crate::error::{ContactError, HistoryError, MessageRequestError, SessionError, StoreError};
use crate::{contacts, correspondents, history, seen_base_keys};

const fn refused(error: MessageRequestError) -> StoreError {
    StoreError::MessageRequest(error)
}

/// What a delete of every request removed and skipped. Public data: it names accounts, so it has
/// no `Display`, and its accounts are what the caller forgets from memory after the commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedRequests {
    removed: Vec<AccountId>,
    unreadable: usize,
}

impl DeletedRequests {
    /// The accounts whose request was removed, in the order of their head names.
    #[must_use]
    pub fn removed(&self) -> &[AccountId] {
        &self.removed
    }

    /// How many requests were skipped because a record of theirs does not read back. A request
    /// that turned out to be accepted is not counted: it is no request.
    #[must_use]
    pub const fn unreadable(&self) -> usize {
        self.unreadable
    }
}

/// Removes the request of `account` that the user chose, inside `transaction`, at the time `now`
/// (unix seconds): every family of the account as an eviction removes it, and a tombstone only
/// where the head says the request removed one.
///
/// # Errors
///
/// [`MessageRequestError::NotARequest`] when the account has no head;
/// [`MessageRequestError::RequestAccepted`] when it has a correspondent record;
/// [`MessageRequestError::RequestUnreadable`] when its head, list, contact or history counter
/// does not read back. Nothing is removed in any of these. [`StoreError::BackendFault`] and the
/// authentication errors of a row.
pub fn delete_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    account: &AccountBytes,
    now: u64,
) -> Result<(), StoreError> {
    remove_chosen_in(transaction, settings, account, now).map(drop)
}

/// [`delete_in`], giving the account the removed request named.
fn remove_chosen_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    account: &AccountBytes,
    now: u64,
) -> Result<AccountId, StoreError> {
    let head = transaction
        .get(&names::head(account))?
        .ok_or_else(|| refused(MessageRequestError::NotARequest))?;
    remove_request_in(transaction, settings, account, &head, now)
}

/// Removes every request the profile holds, inside `transaction`, as [`delete_in`] removes one.
/// A request that is accepted is skipped; one that does not read back is skipped and counted. The
/// profile holds at most `pigeon_core::message_requests::REQUEST_CAP` heads, so the walk is
/// bounded by it.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row: the caller's transaction
/// then rolls back, so no request is removed.
pub fn delete_all_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    now: u64,
) -> Result<DeletedRequests, StoreError> {
    let mut report = DeletedRequests {
        removed: Vec::new(),
        unreadable: 0,
    };
    for name in transaction.names_with_prefix(names::HEAD_PREFIX)? {
        let Some(account) = names::parse_head(&name) else {
            report.unreadable += 1;
            continue;
        };
        match remove_chosen_in(transaction, settings, &account, now) {
            Ok(removed) => report.removed.push(removed),
            Err(StoreError::MessageRequest(MessageRequestError::RequestAccepted)) => {}
            Err(StoreError::MessageRequest(MessageRequestError::RequestUnreadable)) => {
                report.unreadable += 1;
            }
            Err(other) => return Err(other),
        }
    }
    Ok(report)
}

/// Removes the request whose head holds `head_bytes` and gives its account: the reads first (the
/// account is not accepted, the head, the list of seen base keys, the contact and the history
/// counter read back), then the one body of the removal, with the tombstone the head names and
/// the seen-base-key rows the list names.
///
/// # Errors
///
/// [`MessageRequestError::RequestAccepted`] and [`MessageRequestError::RequestUnreadable`], with
/// nothing removed; [`StoreError::BackendFault`] and the authentication errors of a row.
pub(super) fn remove_request_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    victim: &AccountBytes,
    head_bytes: &[u8],
    now: u64,
) -> Result<AccountId, StoreError> {
    ensure_not_accepted(transaction, victim)?;
    let head = unreadable(RequestHead::decode(head_bytes))?;
    let keys = unreadable(seen_base_keys::list_in(transaction, victim))?;
    let account = unreadable_contact(transaction, victim)?;
    unreadable(history::conversation_reads_back_in(transaction, &account))?;
    remove_account_in(
        transaction,
        settings,
        &account,
        now,
        &Removal::eviction(head.tombstone_removed(), keys.entries()),
    )?;
    Ok(account)
}

/// Refuses an account that has a correspondent record. A record that does not read back counts as
/// one: a damaged record is never taken for "not a correspondent".
fn ensure_not_accepted(
    transaction: &Transaction<'_>,
    victim: &AccountBytes,
) -> Result<(), StoreError> {
    match correspondents::contains_bytes_in(transaction, victim) {
        Ok(false) => Ok(()),
        Ok(true) | Err(StoreError::Contact(ContactError::CorrespondentMalformed)) => {
            Err(refused(MessageRequestError::RequestAccepted))
        }
        Err(other) => Err(other),
    }
}

/// The account of the stored contact of `victim`; a contact that is not there or does not read
/// back makes the victim unreadable.
fn unreadable_contact(
    transaction: &Transaction<'_>,
    victim: &AccountBytes,
) -> Result<AccountId, StoreError> {
    unreadable(contacts::account_of_claim_in(transaction, victim))?
        .ok_or_else(|| refused(MessageRequestError::RequestUnreadable))
}

/// `result` with the errors of a record that does not read back made the one unreadable error.
fn unreadable<T>(result: Result<T, StoreError>) -> Result<T, StoreError> {
    result.map_err(|error| match error {
        StoreError::MessageRequest(MessageRequestError::RequestMalformed)
        | StoreError::Session(SessionError::BaseKeyListMalformed)
        | StoreError::Contact(ContactError::ContactMalformed)
        | StoreError::History(HistoryError::HistoryMalformed) => {
            refused(MessageRequestError::RequestUnreadable)
        }
        other => other,
    })
}
