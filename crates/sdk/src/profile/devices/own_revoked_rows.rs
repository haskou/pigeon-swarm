// SPDX-License-Identifier: AGPL-3.0-only
//! The own half of the deletion of the session rows and received grants of a
//! revoked device key (ADR 0011 section 2.6 point 6.5; spec section 3.10.4,
//! point 6.5): the paths that read the own `DeviceList`s. The deletion itself is
//! [`delete_rows`], the one function of `directory/revoked_rows.rs`.
//!
//! - [`delete_keep_revocations`]: the keep of a profile with no anchor. A profile
//!   with an anchor has its keep observed, and `own_observation/rotation_join.rs`
//!   deletes the rows of an observed revocation; with none no transition
//!   exists, so the keep deletes them here.
//! - [`sweep_own`]: the start-up sweep of the own account. It covers a restored
//!   file and a profile of an older build, and is bounded like the contact sweep
//!   (`revoked_rows::sweep`): when no session row and no grant of the own account
//!   exists, no list is read at all.

use pigeon_crypto::{
    account::AccountId, device_auth::DeviceAuthPublicKey, session::record::SessionRecordKeyPrefix,
};
use pigeon_store::{
    database::{Database, Transaction},
    error::{MailboxError, StoreError},
    received_grants::{self, SenderAccountId, SenderDeviceAddress},
    sessions,
};

use super::own_records::{PublishedRecords, holder::revoked_own_keys};
use crate::profile::directory::{address::sender_address, revoked_rows::delete_rows};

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
/// is bounded like the contact sweep (`revoked_rows::sweep`): when no session
/// row and no grant of the own account exists, no list is read at all. A list
/// that cannot be read is skipped (the sweep only removes rows), and the next
/// open tries again.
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
