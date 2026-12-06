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
//! and the holder of a reused id is another address). [`sweep`] runs when a
//! profile opens and deletes the rows of every key a stored contact holds as
//! revoked from the raw records, unverified: a wrong set only costs a new
//! session. Cost is bounded by `MAX_REVOKED_KEYS`.

use std::collections::BTreeSet;

use pigeon_crypto::{
    account::AccountId, device_auth::DeviceAuthPublicKey, session::record::SessionRecordKeyPrefix,
};
use pigeon_store::{
    contacts::{self, ContactRecord, RevokedKey},
    database::{Database, Transaction},
    error::{ContactError, StoreError},
    received_grants, sessions,
};

use super::{address::sender_address, stored_contacts::ReadContact};
use crate::profile::sessions::device_send::QueueDrop;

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

/// The keys of [`newly_revoked_entries`].
pub(in crate::profile) fn newly_revoked(
    held: Option<&ContactRecord>,
    new: &ContactRecord,
) -> Vec<DeviceAuthPublicKey> {
    newly_revoked_entries(held, new)
        .into_iter()
        .map(|(_, key)| key)
        .collect()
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

/// Deletes the session rows of every revoked key of every stored contact, one
/// transaction per contact. A contact whose account holds no session row is not
/// read ([`sessions::held_session_keys`]). A contact the store cannot read is
/// skipped, a contact beside a tombstone included (the sweep only removes rows; its refusal comes when it is read); a
/// database failure stops the open. Errors: `StoreError::BackendFault`.
pub(in crate::profile) fn sweep(database: &Database, queue: &QueueDrop) -> Result<(), StoreError> {
    let held = sessions::held_session_keys(database)?;
    for listed in contacts::stored_account_ids(database)? {
        let Ok(account_id) = listed else { continue };
        if !held.holds_account(&account_id) {
            continue;
        }
        let record = match contacts::load(database, &account_id) {
            Ok(Some(record)) => record,
            Ok(None)
            | Err(StoreError::Contact(
                ContactError::ContactMalformed | ContactError::ContactTombstoneMalformed,
            )) => continue,
            Err(other) => return Err(other),
        };
        let with_rows: Vec<DeviceAuthPublicKey> = newly_revoked(None, &record)
            .into_iter()
            .filter(|key| held.holds_key(&SessionRecordKeyPrefix::of(&account_id, key)))
            .collect();
        if with_rows.is_empty() {
            continue;
        }
        database
            .transaction(|transaction| delete_rows(transaction, &account_id, &with_rows, queue))?;
    }
    Ok(())
}
