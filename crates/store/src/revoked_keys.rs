// SPDX-License-Identifier: AGPL-3.0-only
//! The deletion of the rows of revoked device keys (ADR 0011 section 2.6, merge list, point 6.5):
//! the one body that removes, for the keys a device list revokes, their sessions, the write grants
//! they gave and every copy for them that is not finished, in the transaction that stores the list.
//!
//! The list comes from the network and can hold as many revoked keys as a device list has entries,
//! while the profile holds rows for few of them or none. So the work follows the rows held and not
//! the length of the list: each family is listed once over the names of the account, and a revoked
//! key is deleted for only in the families whose listing found it.

use pigeon_core::outbox::{settings::OutboxSettings, state::DropReason};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::session::record::SessionRecordKeyPrefix;

use crate::database::Transaction;
use crate::error::StoreError;
use crate::received_grants::{self, SenderAccountId, SenderDeviceAddress, SenderDeviceKeyHash};
use crate::{outbox, sessions};

/// Deletes, inside `transaction`, every row that `account_id` holds for one of `keys`, under any
/// device id and in every network: the sessions, the grants received from the key, and the
/// pending, queued and awaiting copies, which end as `Dropped(Revoked)` at `now` (unix seconds).
/// Then it prunes the finished records once. `keys` decides what goes and the rows held decide the
/// cost: 5 listings of names and 1 walk of the finished records, and for each key one range delete
/// in each family that holds a row of it, one with a damaged end included. No key, no store call.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of the store. The caller returns the
/// error from its closure, which rolls the transaction back.
pub fn delete_rows_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    account_id: &AccountId,
    keys: &[DeviceAuthPublicKey],
    now: u64,
) -> Result<(), StoreError> {
    if keys.is_empty() {
        return Ok(());
    }
    let with_session = sessions::session_key_hashes_in(transaction, account_id)?;
    let with_grant = received_grants::sender_key_hashes_in(transaction, account_id)?;
    for key in keys {
        let key_hash = key.device_address_hash();
        if with_session.contains(&key_hash) {
            let prefix = SessionRecordKeyPrefix::of(account_id, key);
            sessions::delete_key_rows_in(transaction, &prefix)?;
        }
        if with_grant.contains(&key_hash) {
            let sender = SenderDeviceAddress::from_parts(
                SenderAccountId(*account_id.as_bytes()),
                SenderDeviceKeyHash(key_hash),
            );
            received_grants::delete_sender_in(transaction, &sender)?;
        }
    }
    outbox::drop_keys_in(
        transaction,
        settings,
        account_id,
        keys,
        DropReason::Revoked,
        now,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests;
