// SPDX-License-Identifier: AGPL-3.0-only
//! The session rows of a revoked device key (ADR 0011 section 2.6 point 6.5): a
//! key a contact's list revokes keeps no session, under any device id.
//!
//! The rows of a revoked key are its session rows and the write grants it gave
//! (`received_grants`, named by the sender device address of the key): a revoked
//! device keeps neither. The deletion is the same for a contact and for the
//! own account (point 6 for an owner device): [`delete_rows`] is the one
//! function that deletes them. It lives in `directory`, the lowest domain of the
//! profile, because the transaction that stores a contact calls it and so do the
//! own-account paths of `devices` (`own_observation/rotation_join.rs` in the
//! transaction that commits an observed revocation, `own_revoked_rows.rs` for the
//! keep of a profile with no anchor and the start-up sweep of the own revoked
//! set). The own half of the rule reads the own lists, which `directory` may not
//! import, so it is in `devices/own_revoked_rows.rs` and calls [`delete_rows`].
//!
//! Two places delete them for a contact, and both name a row only through
//! [`SessionRecordKeyPrefix`]:
//!
//! - **The transaction that stores the list.** [`newly_revoked_by_store`] is the
//!   keys the new contact record holds as revoked and the record it replaces
//!   does not, and the keys the replaced contact held live that a floor of the
//!   new joined list revoked (spec §3.10.4 point 7.2: they leave no tombstone);
//!   [`delete_rows`] removes the rows of those keys in the same transaction
//!   (`Profile::store_contact_with`). The diff is by key: a replay of a list the
//!   contact already holds deletes nothing, so a row that appears under a key
//!   revoked long ago is not this function's business, and the row of the new
//!   holder of a reused id is another address that no revoked key names.
//! - **The start-up sweep.** [`sweep`] runs when a profile opens and deletes the
//!   rows of every key a stored contact holds as revoked. It covers what the
//!   transaction could not: a row that a restored file left behind. It reads
//!   the raw records and verifies no signature: the revoked set is trusted
//!   without one, as `contacts::record::revoked` explains, and deleting a session on a
//!   wrong set only costs a new session.
//!
//! The cost of the transaction is bounded by the revoked set of the list it
//! stores (at most [`pigeon_store::contacts::MAX_REVOKED_KEYS`] keys) plus the
//! live keys of the list it replaces (at most the entry cap) times one indexed
//! range delete. The sweep is bounded by the session rows the profile
//! holds: one pass over their names, then one range delete per revoked key that
//! holds a row, so contacts a stranger's first message created (each with a full
//! revoked set) cost nothing at open when they have no session row.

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

/// The revoked entries that `new` holds and `held` does not (`None`: no contact
/// was stored, so every revoked entry is new). Compared by key alone: the id a
/// key was revoked under can change when two lists join, and the key is what the
/// rows and the notices are named by. The one diff behind the deletion of the
/// session rows and the notice of the removed device (ADR 0011 section 2.6,
/// merge list, points 6.5 and 6.6).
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
/// no contact was stored): the revoked entries of `new` that `held` lacks
/// ([`newly_revoked_entries`]) and the keys `held` holds live that the joined
/// list of `new` no longer holds, a floor revoked them
/// (`StoredContact::floor_revoked_since`), each under the id `held` gives it.
/// The one diff behind the deletion of the rows and the notices of a store.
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
/// account `account_id`, under any device id, and the write grant each key gave
/// in every network.
///
/// # Errors
/// [`StoreError::Sqlite`].
pub(in crate::profile) fn delete_rows(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
    keys: &[DeviceAuthPublicKey],
) -> Result<(), StoreError> {
    for key in keys {
        let prefix = SessionRecordKeyPrefix::of(account_id, key);
        sessions::delete_key_rows_in(transaction, &prefix)?;
        received_grants::delete_sender_in(transaction, &sender_address(account_id, key))?;
    }
    Ok(())
}

/// Deletes the session rows of every revoked key of every stored contact, one
/// transaction per contact (see the module documentation). A contact whose
/// account holds no session row is not even read, and a revoked key that holds
/// none costs no delete: one pass over the row names says which accounts and
/// keys hold rows ([`sessions::held_session_keys`]).
///
/// A contact the store cannot read is skipped: the sweep only removes rows, and
/// the contact's own refusal comes when it is read. A failure of the database
/// itself stops the open.
///
/// # Errors
/// [`StoreError::Sqlite`].
pub(in crate::profile) fn sweep(database: &Database) -> Result<(), StoreError> {
    let held = sessions::held_session_keys(database)?;
    for listed in contacts::stored_account_ids(database)? {
        let Ok(account_id) = listed else { continue };
        if !held.holds_account(&account_id) {
            continue;
        }
        let record = match contacts::load(database, &account_id) {
            Ok(Some(record)) => record,
            Ok(None) | Err(StoreError::Contact(ContactError::ContactMalformed)) => continue,
            Err(other) => return Err(other),
        };
        let with_rows: Vec<DeviceAuthPublicKey> = newly_revoked(None, &record)
            .into_iter()
            .filter(|key| held.holds_key(&SessionRecordKeyPrefix::of(&account_id, key)))
            .collect();
        if with_rows.is_empty() {
            continue;
        }
        database.transaction(|transaction| delete_rows(transaction, &account_id, &with_rows))?;
    }
    Ok(())
}
