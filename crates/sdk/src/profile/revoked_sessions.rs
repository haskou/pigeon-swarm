// SPDX-License-Identifier: AGPL-3.0-only
//! The session rows of a revoked device key (ADR 0011 section 2.6 point 6.5,
//! PS-348): a key a contact's list revokes keeps no session, under any device id.
//!
//! The rows of a revoked key are its session rows and the write grants it gave
//! (`received_grants`, named by the sender device address of the key): a revoked
//! device keeps neither. The deletion is the same for a contact and for the
//! own account (point 6 for an owner device; `own_observation/rotation_join.rs`
//! calls it in the transaction that commits an observed revocation, and
//! [`sweep_own`] covers the own revoked set at open).
//!
//! Two places delete them for a contact, and both name a row only through
//! [`SessionRecordKeyPrefix`]:
//!
//! - **The transaction that stores the list.** [`newly_revoked`] is the keys the
//!   new contact record holds as revoked and the record it replaces does not, and
//!   [`delete_rows`] removes the rows of those keys in the same transaction
//!   (`Profile::store_contact_with`). The diff is by key: a replay of a list the
//!   contact already holds deletes nothing, so a row that appears under a key
//!   revoked long ago is not this function's business, and the row of the new
//!   holder of a reused id is another address that no revoked key names.
//! - **The start-up sweep.** [`sweep`] runs when a profile opens and deletes the
//!   rows of every key a stored contact holds as revoked. It covers what the
//!   transaction could not: a contact migrated from the legacy format (its set is
//!   written when it is first read), and a row that an older build or a restored
//!   file left behind. It reads the raw records and verifies no signature: the
//!   revoked set is trusted without one, as `contacts::revoked` explains, and
//!   deleting a session on a wrong set only costs a new session.
//!
//! The cost of the transaction is bounded by the revoked set of the list it
//! stores (at most [`pigeon_store::contacts::MAX_REVOKED_KEYS`] keys) times one
//! indexed range delete. The sweep is bounded by the session rows the profile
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
    error::{ContactError, MailboxError, StoreError},
    received_grants::{self, SenderDeviceAddress},
    sessions,
};

use super::own_records::{PublishedRecords, holder::revoked_own_keys};
use crate::linking::GrantSender;

/// The revoked entries that `new` holds and `held` does not (`None`: no contact
/// was stored, so every revoked entry is new). Compared by key alone: the id a
/// key was revoked under can change when two lists join, and the key is what the
/// rows and the notices are named by. The one diff behind the deletion of the
/// session rows and the notice of the removed device (ADR 0011 section 2.6,
/// merge list, points 6.5 and 6.6).
pub(super) fn newly_revoked_entries(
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

/// The keys of [`newly_revoked_entries`].
pub(super) fn newly_revoked(
    held: Option<&ContactRecord>,
    new: &ContactRecord,
) -> Vec<DeviceAuthPublicKey> {
    newly_revoked_entries(held, new)
        .into_iter()
        .map(|(_, key)| key)
        .collect()
}

/// The address a write grant of `key` of `account_id` is stored under.
fn grant_address(
    account_id: &AccountId,
    key: &DeviceAuthPublicKey,
) -> Result<SenderDeviceAddress, StoreError> {
    SenderDeviceAddress::parse(&GrantSender::of_device(account_id, key).to_address())
}

/// Deletes, inside `transaction`, every session row of each of `keys` of the
/// account `account_id`, under any device id, and the write grant each key gave
/// in every network.
///
/// # Errors
/// [`StoreError::Sqlite`].
pub(super) fn delete_rows(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
    keys: &[DeviceAuthPublicKey],
) -> Result<(), StoreError> {
    for key in keys {
        let prefix = SessionRecordKeyPrefix::of(account_id, key);
        sessions::delete_key_rows_in(transaction, &prefix)?;
        received_grants::delete_sender_in(transaction, &grant_address(account_id, key)?)?;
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
pub(super) fn sweep(database: &Database) -> Result<(), StoreError> {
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

/// Deletes, inside the keep `transaction` of a profile with no anchor, the rows
/// and grants of every key `new` revokes and the kept list it replaces (`held`)
/// did not (spec section 3.10.4, point 6.5). A profile with an anchor has its
/// keep observed, and `own_observation/rotation_join.rs` deletes them; with none
/// no transition exists, so the keep deletes them here. Compared by key.
///
/// # Errors
/// [`StoreError::Sqlite`].
pub(super) fn delete_keep_revocations(
    transaction: &Transaction<'_>,
    held: Option<&PublishedRecords>,
    new: &PublishedRecords,
) -> Result<(), StoreError> {
    let before = held.map(|held| held.device_list().devices().revoked());
    let newly: Vec<DeviceAuthPublicKey> = new
        .device_list()
        .devices()
        .revoked()
        .into_iter()
        .filter(|key| !before.as_ref().is_some_and(|before| before.contains(key)))
        .collect();
    delete_rows(transaction, new.device_list().account_id(), &newly)
}

/// The start-up sweep for the own account: deletes the session rows and the
/// received grants of every key the own lists hold as revoked
/// ([`revoked_own_keys`]: the kept list and the observed set), in one
/// transaction. It covers a restored file and a profile of an older build, and
/// is bounded like [`sweep`]: when no session row and no grant of the own
/// account exists, no list is read at all. A list that cannot be read is
/// skipped (the sweep only removes rows), and the next open tries again.
///
/// # Errors
/// [`StoreError::Sqlite`] of the reads of the rows and grants and of the delete.
pub(super) fn sweep_own(database: &Database, own: &AccountId) -> Result<(), StoreError> {
    let held = sessions::held_session_keys(database)?;
    let grants = own_grant_addresses(database, own)?;
    if !held.holds_account(own) && grants.as_ref().is_some_and(Vec::is_empty) {
        return Ok(());
    }
    let mut with_rows = Vec::new();
    for key in revoked_own_keys(database, own) {
        let has_row = held.holds_key(&SessionRecordKeyPrefix::of(own, &key));
        let has_grant = match &grants {
            Some(addresses) => addresses.contains(&grant_address(own, &key)?),
            None => true,
        };
        if has_row || has_grant {
            with_rows.push(key);
        }
    }
    if with_rows.is_empty() {
        return Ok(());
    }
    database.transaction(|transaction| delete_rows(transaction, own, &with_rows))
}

/// The sender addresses of the received grants that name a device of `own`.
/// `None` when a grant record has a name that is not canonical: the held grants
/// cannot be listed, so the sweep assumes every revoked key may hold one and
/// deletes by range (the sweep only removes, and a range delete of an absent
/// grant removes nothing).
fn own_grant_addresses(
    database: &Database,
    own: &AccountId,
) -> Result<Option<Vec<SenderDeviceAddress>>, StoreError> {
    let own_part = GrantSender::from_parts(*own.as_bytes(), [0; 32]).to_address();
    let own_part = own_part.split_once('.').map_or("", |(account, _)| account);
    let held = match received_grants::held(database) {
        Ok(held) => held,
        Err(StoreError::Mailbox(MailboxError::ReceivedGrantMalformed)) => return Ok(None),
        Err(other) => return Err(other),
    };
    Ok(Some(
        held.into_iter()
            .map(|(sender, _network)| sender)
            .filter(|sender| {
                sender.as_str().split_once('.').map(|(account, _)| account) == Some(own_part)
            })
            .collect(),
    ))
}
