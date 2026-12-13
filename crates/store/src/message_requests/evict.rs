// SPDX-License-Identifier: AGPL-3.0-only
//! The eviction of one message request, applied from the token of `pigeon_core::message_requests`
//! (ADR 0028 section 2.6): a compare-and-swap on the three facts the token carries, then the
//! removal of the request through the one body of `remove.rs`, which the delete the user asks for
//! uses too.
//!
//! The reads come before the first removal, so a victim that does not read back is refused with
//! nothing removed and the caller takes the next one. A tombstone is written back only where the
//! head says the request removed one; no seen message id is removed, and the owed ones are settled.

use pigeon_core::message_requests::EvictionToken;
use pigeon_core::outbox::settings::OutboxSettings;

use super::{count_in, names, remove::remove_request_in};
use crate::database::Transaction;
use crate::error::{MessageRequestError, StoreError};

/// Evicts the request that `token` names, inside `transaction`, at the time `now` (unix
/// seconds): its contact (and its tombstone when its head says so), session rows, notices,
/// cached profile, trust, grants, fan-out record, queued copies, history conversation, head and
/// list, the seen-base-key rows its list names (a row already wiped is nothing to remove) and the
/// owed acknowledgements of the account, settled.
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
        return Err(StoreError::MessageRequest(
            MessageRequestError::RequestChanged,
        ));
    }
    remove_request_in(transaction, settings, &victim, &head_bytes, now).map(drop)
}
