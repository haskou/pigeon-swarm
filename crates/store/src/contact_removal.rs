// SPDX-License-Identifier: AGPL-3.0-only
//! The removal of an account: one body that removes every record a profile keeps for it, in the
//! caller's transaction, for the delete of a contact, for the eviction of a message request and for
//! the delete of a request the user chose (ADR 0011 section 2.6.7, "The tombstone"; ADR 0021
//! sections 2.6.1 and 2.7; ADR 0014 section 2.6.2).
//!
//! The families, each removed by the module that owns its names: the contact record (replaced by
//! its tombstone on a delete), the sessions of every device, the notices of removed devices, the
//! cached public profile, the correspondent record (none on an eviction), the trust record, the
//! mark that the contact wrote, the local name, the kept nodes, the write grants received, the
//! fan-out record, every queued or waiting copy (ended as `Dropped(ContactGone)`), the unsent
//! texts, the local history, the head and the texts of a message request and the list of seen base
//! keys of the account, removed by name without reading it so a damaged list never blocks the
//! delete. The acknowledgements still owed for the account are settled: its owed seen ids become
//! shown ones, so a later acceptance of the account acknowledges no text that was removed. What
//! stays is replay protection that expires on its own: used prekey ids and seen message ids, and
//! the seen-base-key rows. Those rows go only with the wipe of their prekey pair or with a removal
//! of a message request, the rows the list names; a delete of a contact keeps them. The caller
//! opens the transaction, so a failure in any family rolls back every other.

use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::time::end_of_second_ms;
use pigeon_crypto::account::AccountId;

use crate::database::Transaction;
use crate::error::StoreError;
use crate::seen_base_keys::BaseKeyEntry;
use crate::{
    contact_device_notices, contacts, correspondents, grant_fanout, heard_from, history,
    kept_nodes, local_names, message_requests, outbox, public_profiles, received_grants,
    seen_base_keys, seen_messages, sessions,
};

/// What the removal of an account does besides removing its records: whether it leaves a
/// tombstone and which seen-base-key rows it removes.
pub(crate) struct Removal<'a> {
    tombstone: bool,
    listed_base_keys: &'a [BaseKeyEntry],
}

impl<'a> Removal<'a> {
    /// The delete of a contact: its tombstone is written and every seen base key stays.
    pub(crate) const fn delete() -> Removal<'static> {
        Removal {
            tombstone: true,
            listed_base_keys: &[],
        }
    }

    /// The removal of a message request, by an eviction or by the user: a tombstone only when
    /// `tombstone` says the request removed one, and the seen-base-key rows of `listed_base_keys`
    /// go with it.
    pub(crate) const fn eviction(tombstone: bool, listed_base_keys: &'a [BaseKeyEntry]) -> Self {
        Self {
            tombstone,
            listed_base_keys,
        }
    }

    /// Whether the removal writes the tombstone of the contact, which is made from its whole
    /// record.
    pub(crate) const fn writes_tombstone(&self) -> bool {
        self.tombstone
    }
}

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
    remove_account_in(transaction, settings, account_id, now, &Removal::delete())
}

/// The body of [`delete_contact_in`] and of the removal of a message request: every family of
/// `account_id`, then the head and the texts of its request, its list of seen base keys, the
/// seen-base-key rows `removal` names and the settle of its owed acknowledgements. The contact
/// record is read first, so an account that is no contact changes nothing.
///
/// # Errors
///
/// As [`delete_contact_in`].
pub(crate) fn remove_account_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    account_id: &AccountId,
    now: u64,
    removal: &Removal<'_>,
) -> Result<(), StoreError> {
    if removal.writes_tombstone() {
        contacts::delete_in(transaction, account_id)?;
    } else {
        contacts::delete_without_tombstone_in(transaction, account_id)?;
    }
    sessions::delete_account_rows_in(transaction, account_id)?;
    contact_device_notices::delete_in(transaction, account_id)?;
    public_profiles::delete_contact_in(transaction, account_id)?;
    correspondents::delete_in(transaction, account_id)?;
    correspondents::trust::delete_in(transaction, account_id)?;
    heard_from::delete_in(transaction, account_id)?;
    local_names::delete_in(transaction, account_id)?;
    kept_nodes::delete_in(transaction, account_id)?;
    received_grants::delete_account_in(transaction, account_id)?;
    grant_fanout::delete_in(transaction, account_id)?;
    outbox::drop_for_deleted_contact_in(transaction, settings, account_id, now)?;
    history::delete_conversation(transaction, account_id, settings, now)?;
    message_requests::remove_head_in(transaction, account_id.as_bytes())?;
    message_requests::remove_texts_in(transaction, account_id.as_bytes())?;
    seen_base_keys::delete_list_in(transaction, account_id.as_bytes())?;
    seen_base_keys::delete_listed_in(transaction, removal.listed_base_keys)?;
    seen_messages::settle_account_in(transaction, account_id, end_of_second_ms(now))?;
    Ok(())
}
