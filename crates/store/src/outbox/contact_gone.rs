// SPDX-License-Identifier: AGPL-3.0-only
//! The end of every copy of a contact the user deleted (ADR 0021 section 2.6.2, state table rows
//! `Dropped(ContactGone)`): the queued copies and the copies that wait for an acknowledgement,
//! of every device of the account, in the caller's transaction, which this module never opens.
//! The range drop is the one of `drops`; the move of each copy is the one row of
//! `pigeon_core::outbox::state` for the trigger, so the table stays the only rule.

use pigeon_core::outbox::{settings::OutboxSettings, state::DropReason};
use pigeon_crypto::account::AccountId;

use super::drops::drop_queued_for_account;
use crate::database::Transaction;
use crate::error::StoreError;

/// Ends every queued copy and every copy awaiting its acknowledgement of every device of
/// `account` as `Dropped(ContactGone)` at `now`, and returns how many rows were removed. A full
/// outbox never blocks the drop: it only removes rows and writes finished records, pruned
/// above their cap.
///
/// # Errors
/// [`crate::error::OutboxError::NotAnEnding`] when the table has no such move;
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub fn drop_for_deleted_contact_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    account: &AccountId,
    now: u64,
) -> Result<usize, StoreError> {
    drop_queued_for_account(transaction, settings, account, DropReason::ContactGone, now)
}
