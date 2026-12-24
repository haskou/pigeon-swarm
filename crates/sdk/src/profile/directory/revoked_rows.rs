// SPDX-License-Identifier: AGPL-3.0-only
//! The session rows of a revoked device key (ADR 0011 section 2.6 point 6.5): a
//! key a contact's list revokes keeps no session, under any device id.
//!
//! A revoked key's rows are its session rows and the write grants it gave.
//! [`delete_rows`] is the one function that deletes them, for a contact and for
//! the own account; it lives in `directory`, the lowest domain, because the
//! contact transaction and the own paths of `devices` call it (the own half
//! reads the own lists, which `directory` may not import:
//! `devices/own_revoked_rows.rs`). Rows are named only through
//! [`SessionRecordKeyPrefix`]. The transaction that stores a list deletes the
//! rows of [`newly_revoked_by_store`] (a diff by key: a replay deletes nothing,
//! and the holder of a reused id is another address). [`sweep_account`] deletes
//! the rows of every key a stored contact holds as revoked, from the raw record,
//! unverified: a wrong set only costs a new session. It checks only the keys it
//! deletes for.

use std::collections::BTreeSet;

use pigeon_crypto::{
    account::AccountId,
    device_auth::{DEVICE_ADDRESS_HASH_LEN, DeviceAuthPublicKey},
    session::record::SessionRecordKeyPrefix,
};
use pigeon_store::{
    contacts::{self, ContactRecord, RevokedKey},
    database::{Database, Transaction},
    error::{ContactError, StoreError},
    received_grants, sessions,
};

use super::{address::sender_address, queue_drop::QueueDrop, stored_contacts::ReadContact};

/// The revoked entries that `new` holds and `held` does not (`None`: no contact
/// was stored, so every revoked entry is new). Compared by key alone: the id a
/// key was revoked under can change when two lists join (ADR 0011 section 2.6,
/// merge list, points 6.5 and 6.6). The one diff behind the session-row
/// deletion and the removed-device notice.
pub(in crate::profile) fn newly_revoked_entries(
    held: Option<&ContactRecord>,
    new: &ContactRecord,
) -> Vec<RevokedKey> {
    let known: BTreeSet<_> = held
        .map(ContactRecord::revoked_keys)
        .unwrap_or_default()
        .iter()
        .map(|(_, key)| key.serialize())
        .collect();
    new.revoked_keys()
        .iter()
        .filter(|(_, key)| !known.contains(&key.serialize()))
        .copied()
        .collect()
}

/// The entries a store of the contact `new` over `held` newly revokes (`None`:
/// no contact stored): the revoked entries of `new` that `held` lacks and the
/// keys `held` holds live that the joined list of `new` no longer holds, a
/// floor revoked them (`StoredContact::floor_revoked_since`). The one diff
/// behind the deletion of the rows and notices of a store.
pub(in crate::profile) fn newly_revoked_by_store(
    held: Option<&ReadContact>,
    new: &ReadContact,
) -> Vec<RevokedKey> {
    let mut entries = newly_revoked_entries(held.map(ReadContact::record), new.record());
    if let Some(held) = held {
        entries.extend(new.contact.floor_revoked_since(&held.contact));
    }
    entries
}

/// Deletes, inside `transaction`, every session row of each of `keys` of the
/// account `account_id`, under any device id, the write grant each key gave in
/// every network, and the queued copies of the key (the outbox, ADR 0021
/// section 2.6.2): a copy sealed for a revoked key is dropped here, in the
/// transaction that stores the revocation, and never sent, also not to a new
/// holder of the id. Errors: `StoreError::BackendFault`.
pub(in crate::profile) fn delete_rows(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
    keys: &[DeviceAuthPublicKey],
    queue: &QueueDrop,
) -> Result<(), StoreError> {
    for key in keys {
        let prefix = SessionRecordKeyPrefix::of(account_id, key);
        sessions::delete_key_rows_in(transaction, &prefix)?;
        queue.revoked(transaction, &prefix)?;
        received_grants::delete_sender_in(transaction, &sender_address(account_id, key))?;
    }
    Ok(())
}

/// Deletes the rows of every revoked key of the stored contact of `account_hex`
/// that holds a session row, in one transaction. `held` is the key hashes of
/// the session names of the account: the revoked keys are compared with them
/// ([`contacts::revoked_keys_held_in`]), so the contact costs a key check only
/// for a key that is deleted. A contact the store cannot read is skipped, one
/// beside a tombstone included (the sweep only removes rows; the refusal comes
/// when the contact is read). When it runs: `contact_sweep`. Errors:
/// `StoreError::BackendFault`.
pub(super) fn sweep_account(
    database: &Database,
    account_hex: &str,
    held: &BTreeSet<[u8; DEVICE_ADDRESS_HASH_LEN]>,
    queue: &QueueDrop,
) -> Result<(), StoreError> {
    match contacts::revoked_keys_held_in(database, account_hex, held) {
        Ok(Some((account_id, keys))) => database.transaction(|transaction| {
            delete_rows(transaction, &account_id, &keys, queue)?;
            #[cfg(test)]
            fault_hook::fail_when_armed()?;
            Ok(())
        }),
        Ok(None)
        | Err(StoreError::Contact(
            ContactError::ContactMalformed | ContactError::ContactTombstoneMalformed,
        )) => Ok(()),
        Err(other) => Err(other),
    }
}

#[cfg(test)]
pub(in crate::profile) mod fault_hook {
    //! The test hook of a sweep: a test arms the failure that the sweep of a contact with a row to
    //! delete meets inside its transaction, after the rows went.

    use super::StoreError;
    use crate::hook_slot::{self, Armed, HookSlot};

    type Fault = Box<dyn FnMut() -> Result<(), StoreError>>;

    thread_local! {
        static AFTER_ROWS: HookSlot<Fault> = const { hook_slot::empty() };
    }

    /// Makes every such sweep of this test thread meet `fault` until the guard drops; an error it
    /// returns rolls the sweep back.
    pub(in crate::profile) fn set(
        fault: impl FnMut() -> Result<(), StoreError> + 'static,
    ) -> Armed<Fault> {
        hook_slot::arm(&AFTER_ROWS, Box::new(fault))
    }

    /// The failure the armed hook returns, if one is armed.
    pub(super) fn fail_when_armed() -> Result<(), StoreError> {
        hook_slot::run(&AFTER_ROWS, |fault| fault()).unwrap_or(Ok(()))
    }
}
