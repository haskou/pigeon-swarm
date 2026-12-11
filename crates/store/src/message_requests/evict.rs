// SPDX-License-Identifier: AGPL-3.0-only
//! The eviction of one message request, applied from the token of `pigeon_core::message_requests`
//! (ADR 0028 section 2.6): a compare-and-swap on the three facts the token carries, then the
//! removal of every family of the account through the one body of `contact_removal.rs`.
//!
//! Every read comes before the first removal, so a victim that does not read back is refused
//! with nothing removed and the caller takes the next one. A tombstone is written back only
//! where the head says the request removed one; no seen message id is touched.

use pigeon_core::message_requests::{AccountBytes, EvictionToken};
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_crypto::account::AccountId;

use super::{RequestHead, count_in, names};
use crate::contact_removal::{Removal, remove_account_in};
use crate::database::Transaction;
use crate::error::{ContactError, HistoryError, MessageRequestError, SessionError, StoreError};
use crate::{contacts, correspondents, history, seen_base_keys};

const fn refused(error: MessageRequestError) -> StoreError {
    StoreError::MessageRequest(error)
}

/// Evicts the request that `token` names, inside `transaction`, at the time `now` (unix
/// seconds): its contact (and its tombstone when its head says so), session rows, notices,
/// cached profile, trust, grants, fan-out record, queued copies, history conversation, head and
/// list, and the seen-base-key rows its list names (a row already wiped is nothing to remove).
///
/// # Errors
///
/// [`MessageRequestError::RequestChanged`] when the head no longer holds the bytes of the token
/// or the profile no longer holds its count; [`MessageRequestError::RequestAccepted`] when the
/// account has a correspondent record; [`MessageRequestError::RequestUnreadable`] when its head,
/// list, contact or history counter does not read back. Nothing is removed in any of these.
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn evict_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    token: EvictionToken,
    now: u64,
) -> Result<(), StoreError> {
    let (victim, head_bytes, count) = token.into_parts();
    let stored_head = transaction.get(&names::head(&victim))?;
    if stored_head.as_deref().map(Vec::as_slice) != Some(head_bytes.as_slice())
        || count_in(transaction)? != count
    {
        return Err(refused(MessageRequestError::RequestChanged));
    }
    ensure_not_accepted(transaction, &victim)?;
    let head = unreadable(RequestHead::decode(&head_bytes))?;
    let keys = unreadable(seen_base_keys::list_in(transaction, &victim))?;
    let account = unreadable_contact(transaction, &victim)?;
    unreadable(history::conversation_reads_back_in(transaction, &account))?;
    remove_account_in(
        transaction,
        settings,
        &account,
        now,
        &Removal::eviction(head.tombstone_removed(), keys.entries()),
    )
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
