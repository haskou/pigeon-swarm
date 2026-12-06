// SPDX-License-Identifier: AGPL-3.0-only
//! The end of every copy of a contact the user deleted (ADR 0021 section 2.6.2, state table rows
//! `Dropped(ContactGone)`): the queued copies and the copies that wait for an acknowledgement,
//! of every device of the account.
//!
//! One range per family, in the caller's transaction, which this module never opens. Both go by
//! the one range drop of `ending`: the names are listed, the range is deleted and a finished
//! record is written for each canonical name. The move of each is the one row of
//! `pigeon_core::outbox::state` for the trigger, so the table stays the only rule.

use pigeon_core::outbox::{
    settings::OutboxSettings,
    state::{DeliveryState, DropReason, Trigger, transition},
};
use pigeon_crypto::account::AccountId;

use super::ending::{drop_queued_for_account, drop_range_as};
use super::names::{NameRange, awaiting_ending_name};
use crate::database::Transaction;
use crate::error::{OutboxError, StoreError};

/// Ends every queued copy and every copy awaiting its acknowledgement of every device of
/// `account` as `Dropped(ContactGone)` at `now`, and returns how many rows were removed. A full
/// outbox never blocks the drop: it only removes rows and writes finished records, pruned
/// above their cap.
///
/// # Errors
/// [`OutboxError::NotAnEnding`] when the table has no such move; [`StoreError::BackendFault`] and
/// the authentication errors of the store.
pub fn drop_for_deleted_contact_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    account: &AccountId,
    now: u64,
) -> Result<usize, StoreError> {
    let queued =
        drop_queued_for_account(transaction, settings, account, DropReason::ContactGone, now)?;
    let awaiting = drop_awaiting(transaction, settings, account, now)?;
    Ok(queued + awaiting)
}

/// The waiting copies of `account`: each record goes and its finished record is written in its
/// place.
fn drop_awaiting(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    account: &AccountId,
    now: u64,
) -> Result<usize, StoreError> {
    let ending = transition(
        Some(DeliveryState::AwaitingAck),
        Trigger::Dropped(DropReason::ContactGone),
    )
    .map_err(OutboxError::from)?
    .ok_or(OutboxError::NotAnEnding)?;
    drop_range_as(
        transaction,
        settings,
        &NameRange::awaiting_of_account(account),
        ending,
        awaiting_ending_name,
        now,
    )
}
