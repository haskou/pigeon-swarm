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
//!   transaction could not: a row that a restored file left behind. It reads
//!   the raw records and verifies no signature: the revoked set is trusted
//!   without one, as `contacts::revoked` explains, and deleting a session on a
//!   wrong set only costs a new session.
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
    received_grants::{self, SenderAccountId, SenderDeviceAddress},
    sessions,
};

use crate::profile::devices::{
    grants::address::sender_address,
    own_records::{PublishedRecords, holder::revoked_own_keys},
};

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

/// Deletes, inside the keep `transaction` of a profile with no anchor, the rows
/// and grants of every key `new` revokes and the kept list it replaces (`held`)
/// did not (spec section 3.10.4, point 6.5). A profile with an anchor has its
/// keep observed, and `own_observation/rotation_join.rs` deletes them; with none
/// no transition exists, so the keep deletes them here. Compared by key.
///
/// # Errors
/// [`StoreError::Sqlite`].
pub(in crate::profile) fn delete_keep_revocations(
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
pub(in crate::profile) fn sweep_own(
    database: &Database,
    own: &AccountId,
) -> Result<(), StoreError> {
    let held = sessions::held_session_keys(database)?;
    let grants = own_grant_addresses(database, own)?;
    if !held.holds_account(own) && grants.as_ref().is_some_and(Vec::is_empty) {
        return Ok(());
    }
    let mut with_rows = Vec::new();
    for key in revoked_own_keys(database, own) {
        let has_row = held.holds_key(&SessionRecordKeyPrefix::of(own, &key));
        let has_grant = match &grants {
            Some(addresses) => addresses.contains(&sender_address(own, &key)),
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
    let own_part = SenderAccountId(*own.as_bytes());
    let held = match received_grants::held(database) {
        Ok(held) => held,
        Err(StoreError::Mailbox(MailboxError::ReceivedGrantMalformed)) => return Ok(None),
        Err(other) => return Err(other),
    };
    Ok(Some(
        held.into_iter()
            .map(|(sender, _network)| sender)
            .filter(|sender| sender.account_part() == own_part)
            .collect(),
    ))
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::mothers;
    use pigeon_store::received_grants::SenderDeviceKeyHash;

    use super::*;
    use crate::{linking::test_support::received_write_grant, profile::Profile};

    const PASSWORD: &str = "own grant addresses test password";

    /// A real profile of mother account A in `directory`.
    fn profile(directory: &tempfile::TempDir) -> Profile {
        Profile::open_or_create(
            &directory.path().join("profile.db"),
            PASSWORD.as_bytes(),
            mothers::provisioning_a(),
        )
        .unwrap()
    }

    fn address(account: [u8; 32], key_hash: [u8; 32]) -> SenderDeviceAddress {
        SenderDeviceAddress::from_parts(SenderAccountId(account), SenderDeviceKeyHash(key_hash))
    }

    #[test]
    fn the_own_grant_addresses_are_those_whose_account_part_is_the_own_account() {
        let directory = tempfile::tempdir().unwrap();
        let profile = profile(&directory);
        let own = *profile.account_id.as_bytes();
        let first_own = address(own, [0x11; 32]);
        let second_own = address(own, [0x22; 32]);
        // Another account whose device part is the own account bytes: a swap of
        // the two parts would take it for an own address.
        let swapped_twin = address([0x33; 32], own);
        for sender in [&first_own, &second_own, &swapped_twin] {
            received_grants::store(
                &profile.database,
                &profile.root_key,
                sender,
                &received_write_grant(b"public"),
            )
            .unwrap();
        }

        let addresses = own_grant_addresses(&profile.database, &profile.account_id).unwrap();

        assert_eq!(addresses, Some(vec![first_own, second_own]));
    }

    #[test]
    fn a_grant_name_that_is_not_canonical_leaves_the_own_grant_addresses_unknown() {
        let directory = tempfile::tempdir().unwrap();
        let profile = profile(&directory);
        assert!(
            profile
                .database
                .put_if_absent("grant.v1.not-an-address.7075626c6963", &[0; 135])
                .unwrap()
        );

        let addresses = own_grant_addresses(&profile.database, &profile.account_id).unwrap();

        assert_eq!(addresses, None);
    }
}
