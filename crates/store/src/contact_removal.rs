// SPDX-License-Identifier: AGPL-3.0-only
//! The delete of a contact: one function that removes every record a profile keeps for an
//! account and leaves its tombstone, in the caller's transaction (ADR 0011 section 2.6.7,
//! "The tombstone"; ADR 0021 section 2.6.1).
//!
//! The families, each removed by the module that owns its names: the contact record (replaced by
//! its tombstone), the sessions of every device, the notices of removed devices, the cached
//! public profile, the correspondent record, the trust record, the write grants received, the
//! fan-out record, every queued or waiting copy (ended as `Dropped(ContactGone)`) and the local
//! history. What stays is replay protection that expires on its own: seen base keys, used prekey
//! ids and seen message ids. The caller opens the transaction, so a failure in any family rolls
//! back every other.

use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_crypto::account::AccountId;

use crate::database::Transaction;
use crate::error::StoreError;
use crate::{
    contact_device_notices, contacts, correspondents, grant_fanout, history, outbox,
    public_profiles, received_grants, sessions,
};

/// Removes every record of `account_id` and writes its tombstone, inside `transaction`; the
/// queued and waiting copies end at the time `now` (unix seconds) under `settings`. The contact
/// record is read first, so an account that is no contact changes nothing.
///
/// # Errors
///
/// [`crate::error::ContactError::ContactUnknown`] for an account with no contact record;
/// [`crate::error::ContactError::ContactTombstoneMalformed`] and
/// [`crate::error::ContactError::ContactMalformed`] for records of the account that do not read
/// back; [`crate::error::HistoryError::HistoryMalformed`] for a history counter that is not in
/// the shape the store writes; [`StoreError::BackendFault`] and the authentication errors of
/// the store. The caller returns the error from its closure, which rolls the transaction back.
pub fn delete_contact_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    account_id: &AccountId,
    now: u64,
) -> Result<(), StoreError> {
    contacts::delete_in(transaction, account_id)?;
    sessions::delete_account_rows_in(transaction, account_id)?;
    contact_device_notices::delete_in(transaction, account_id)?;
    public_profiles::delete_contact_in(transaction, account_id)?;
    correspondents::delete_in(transaction, account_id)?;
    correspondents::trust::delete_in(transaction, account_id)?;
    received_grants::delete_account_in(transaction, account_id)?;
    grant_fanout::delete_in(transaction, account_id)?;
    outbox::drop_for_deleted_contact_in(transaction, settings, account_id, now)?;
    history::delete_conversation(transaction, account_id, settings, now)
}
