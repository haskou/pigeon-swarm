// SPDX-License-Identifier: AGPL-3.0-only
//! The removal of message requests: the one body that an eviction and the delete the user asks
//! for share, and the delete of one request or of many (ADR 0021 section 2.7, ADR 0028 section 2.6).
//!
//! A request is removed by [`remove_checked_in`]: it reads the contact and the history counter of
//! the account before the first write, so a request without them is refused with nothing removed,
//! then removes every family of the account through `contact_removal.rs`. A delete the user asks
//! for goes through the same body as an eviction and has no second removal path: the tombstone
//! comes back only where the head says the request removed one, and the seen message ids stay.
//! The difference is a head or a list of seen base keys that does not read back: an eviction never
//! takes such a request, and the user can still delete it ([`remove_chosen_in`]).
//! The delete of many ([`delete_named_in`]) removes the requests that the caller names as the list
//! named them, and no other. It runs in the caller's transaction, so the removals and the skip of
//! the ones that cannot be removed are one commit. Before each stored head it asks the caller
//! whether to stop; a stop is an error of its own ([`DeleteAllError::Stopped`]), so the
//! transaction rolls back and every request stays.

use std::collections::BTreeSet;

use pigeon_core::message_requests::AccountBytes;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_crypto::account::AccountId;

use super::{RequestHead, RequestName, names};
use crate::contact_removal::{Removal, remove_account_in};
use crate::database::{RawRecords, Transaction};
use crate::error::{ContactError, HistoryError, MessageRequestError, SessionError, StoreError};
use crate::seen_base_keys::{self, KeyList};
use crate::{contacts, correspondents, history};

const fn refused(error: MessageRequestError) -> StoreError {
    StoreError::MessageRequest(error)
}

/// What became of the requests a delete of many was asked for. Public data: it names accounts, so
/// it has no `Display`, and its accounts are what the caller forgets from memory after the commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedRequests {
    removed: Vec<AccountId>,
    unreadable: usize,
    gone: usize,
}

impl DeletedRequests {
    /// The accounts whose request was removed, in the order of their head names.
    #[must_use]
    pub fn removed(&self) -> &[AccountId] {
        &self.removed
    }

    /// How many named requests are there and were left because their contact or their own history
    /// counter does not read back.
    #[must_use]
    pub const fn unreadable(&self) -> usize {
        self.unreadable
    }

    /// How many named requests are not there any more: evicted, deleted, accepted or replaced by a
    /// newer request of the account.
    #[must_use]
    pub const fn gone(&self) -> usize {
        self.gone
    }
}

/// Why a delete of many requests removed none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a stop the caller asked for and a failure of the store, which the caller must tell apart"
)]
pub enum DeleteAllError {
    /// The caller asked for the stop before the last stored head was reached.
    #[error("the delete of the message requests was stopped")]
    Stopped,
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Removes the request of `account` that the user chose, inside `transaction`, at the time `now`
/// (unix seconds): every family of the account as an eviction removes it, and a tombstone only
/// where the head says the request removed one. A request whose head does not read back is removed
/// as a contact is, with a tombstone; one whose list of seen base keys does not read back is
/// removed too, and the rows the list named stay until their prekey pair is wiped.
///
/// # Errors
///
/// [`MessageRequestError::NotARequest`] when the account has no head;
/// [`MessageRequestError::RequestAccepted`] when it has a correspondent record;
/// [`MessageRequestError::RequestUnreadable`] when its contact or its own history counter does not
/// read back; [`HistoryError::HistoryMalformed`] when the counter of any other conversation does
/// not, which every removal reads. Nothing is removed in any of these.
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn delete_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    account: &AccountBytes,
    now: u64,
) -> Result<(), StoreError> {
    remove_chosen_in(transaction, settings, account, now).map(drop)
}

/// [`delete_in`], giving the account the removed request named. A damaged head no longer says
/// whether the request had removed a tombstone, so the removal is the delete of a contact: its
/// tombstone keeps the floors of the account. A damaged list names no row to remove, and a seen
/// base key that stays only refuses a replay.
fn remove_chosen_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    account: &AccountBytes,
    now: u64,
) -> Result<AccountId, StoreError> {
    let head = transaction
        .get(&names::head(account))?
        .ok_or_else(|| refused(MessageRequestError::NotARequest))?;
    ensure_not_accepted(transaction, account)?;
    let Ok(head) = RequestHead::decode(&head) else {
        return remove_checked_in(transaction, settings, account, now, &Removal::delete());
    };
    let keys = match seen_base_keys::list_in(transaction, account) {
        Err(StoreError::Session(SessionError::BaseKeyListMalformed)) => KeyList::default(),
        read => read?,
    };
    let removal = Removal::eviction(head.tombstone_removed(), keys.entries());
    remove_checked_in(transaction, settings, account, now, &removal)
}

/// Removes the requests `named` that are still there, inside `transaction`, each as [`delete_in`]
/// removes one, and no other. A request that nobody named stays whole: one that arrived later, one
/// that took the place of a named one, and one whose head reads back where its name says that it
/// did not, or the other way round. A named one that is accepted by now is no request any more; one
/// that [`delete_in`] refuses as unreadable stays and is counted.
///
/// The walk is over the stored heads, at most `pigeon_core::message_requests::REQUEST_CAP`, so the
/// number of names costs no read. `stops` is asked before each head, one that is then passed over
/// included, and not after the last one: from there on, the delete goes to its commit.
///
/// # Errors
///
/// [`DeleteAllError::Stopped`] when `stops` says so, and as [`DeleteAllError::Store`]:
/// [`HistoryError::HistoryMalformed`] when a request is removed while the history counter of
/// another conversation, a skipped request included, does not read back;
/// [`StoreError::BackendFault`] and the authentication errors of a row: the caller's transaction
/// then rolls back, so no request is removed.
pub fn delete_named_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    named: &BTreeSet<RequestName>,
    now: u64,
    mut stops: impl FnMut() -> bool,
) -> Result<DeletedRequests, DeleteAllError> {
    let mut removed = Vec::new();
    let mut unreadable = 0;
    for name in transaction.names_with_prefix(names::HEAD_PREFIX)? {
        if stops() {
            return Err(DeleteAllError::Stopped);
        }
        let Some(account) = names::parse_head(&name) else {
            continue;
        };
        let Some(head) = transaction.get(&name)? else {
            continue;
        };
        if !named.contains(&RequestName::of_stored(account, &head)) {
            continue;
        }
        match remove_chosen_in(transaction, settings, &account, now) {
            Ok(account) => removed.push(account),
            Err(StoreError::MessageRequest(MessageRequestError::RequestAccepted)) => {}
            Err(StoreError::MessageRequest(MessageRequestError::RequestUnreadable)) => {
                unreadable += 1;
            }
            Err(other) => return Err(other.into()),
        }
    }
    // Each name fits at most one stored head, so the rest of the names fit none.
    let gone = named.len() - removed.len() - unreadable;
    Ok(DeletedRequests {
        removed,
        unreadable,
        gone,
    })
}

/// Removes the request to evict, whose head holds `head_bytes`, and gives its account: the reads
/// first (the account is not accepted, the head, the list of seen base keys, the contact and the
/// history counter read back), then the one body of the removal, with the tombstone the head names
/// and the seen-base-key rows the list names.
///
/// # Errors
///
/// [`MessageRequestError::RequestAccepted`] and [`MessageRequestError::RequestUnreadable`], with
/// nothing removed; [`HistoryError::HistoryMalformed`] for the counter of another conversation;
/// [`StoreError::BackendFault`] and the authentication errors of a row.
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
    let removal = Removal::eviction(head.tombstone_removed(), keys.entries());
    remove_checked_in(transaction, settings, victim, now, &removal)
}

/// The one body of the two removals of a request that is not accepted: the contact and the history
/// counter of `account` read back, then every family of it goes as `removal` says. The account
/// lookup checks no device key of the contact; a tombstone is made from the whole record, so where
/// `removal` writes one the record is read in full too, before the first write.
///
/// # Errors
///
/// As [`delete_in`] for an account that has a head.
fn remove_checked_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    account: &AccountBytes,
    now: u64,
    removal: &Removal<'_>,
) -> Result<AccountId, StoreError> {
    let account = unreadable_contact(transaction, account)?;
    if removal.writes_tombstone() {
        unreadable(contacts::check_deletable_in(transaction, &account))?;
    }
    unreadable(history::conversation_reads_back_in(transaction, &account))?;
    remove_account_in(transaction, settings, &account, now, removal)?;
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
        | StoreError::Contact(
            ContactError::ContactMalformed | ContactError::ContactTombstoneMalformed,
        )
        | StoreError::History(HistoryError::HistoryMalformed) => {
            refused(MessageRequestError::RequestUnreadable)
        }
        other => other,
    })
}
