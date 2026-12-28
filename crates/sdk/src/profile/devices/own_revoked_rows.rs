// SPDX-License-Identifier: AGPL-3.0-only
//! The own half of the deletion of the session rows and received grants of a
//! revoked device key (ADR 0011 section 2.6 point 6.5; spec section 3.10.4,
//! point 6.5): the paths that read the own `DeviceList`s. The deletion itself is
//! [`delete_rows`], the one function of `directory/revoked_rows.rs`.
//!
//! Both also drop the queued copies of the key (the outbox of ADR 0021 section
//! 2.6.2), through [`delete_rows`], in the same transaction.
//!
//! - [`delete_keep_revocations`]: the keep of a profile with no anchor. A profile
//!   with an anchor has its keep observed, and `own_observation/rotation_join.rs`
//!   deletes the rows of an observed revocation; with none no transition
//!   exists, so the keep deletes them here.
//! - [`sweep_own`]: the start-up sweep of the own account. It covers a restored
//!   file and a profile of an older build, and starts from the names of the own rows: when
//!   no session row and no grant of the own account exists, no list is read at
//!   all.

use pigeon_crypto::{
    account::AccountId, device_auth::DeviceAuthPublicKey, session::record::StoredAddressKey,
};
use pigeon_store::{
    database::{Database, Transaction},
    error::StoreError,
    received_grants, sessions,
};

use super::own_records::{PublishedRecords, holder::revoked_own_keys};
use crate::profile::directory::{queue_drop::QueueDrop, revoked_rows::delete_rows};

/// Deletes, inside the keep `transaction` of a profile with no anchor, the rows
/// and grants of every key `new` revokes that the replaced list (`held`) did
/// not (spec section 3.10.4, point 6.5). A profile with an anchor has its keep
/// observed and `rotation_join.rs` deletes them. Compared by key. Errors:
/// `StoreError::BackendFault`.
pub(in crate::profile) fn delete_keep_revocations(
    transaction: &Transaction<'_>,
    held: Option<&PublishedRecords>,
    new: &PublishedRecords,
    queue: &QueueDrop,
) -> Result<(), StoreError> {
    let before = held.map(|held| held.device_list_crypto().devices().revoked());
    let newly: Vec<DeviceAuthPublicKey> = new
        .device_list_crypto()
        .devices()
        .revoked()
        .into_iter()
        .filter(|key| !before.as_ref().is_some_and(|before| before.contains(key)))
        .collect();
    delete_rows(
        transaction,
        new.device_list_crypto().account_id(),
        &newly,
        queue,
    )
}

/// The start-up sweep for the own account: deletes the session rows and
/// received grants of every key the own lists hold as revoked, in one
/// transaction. It starts from the names of the own rows: their key hashes say
/// which keys hold one, and only a revoked key among them is checked and
/// deleted ([`revoked_own_keys`]). With no row and no grant of the own account
/// no list is read. A list that cannot be read is skipped; the next open
/// retries.
pub(in crate::profile) fn sweep_own(
    database: &Database,
    own: &AccountId,
    queue: &QueueDrop,
) -> Result<(), StoreError> {
    let mut held =
        sessions::session_key_hashes_of(database, &StoredAddressKey::account_part_of(own))?;
    held.extend(received_grants::sender_key_hashes_of(database, own)?);
    if held.is_empty() {
        return Ok(());
    }
    let with_rows = revoked_own_keys(database, own, &held);
    if with_rows.is_empty() {
        return Ok(());
    }
    database.transaction(|transaction| delete_rows(transaction, own, &with_rows, queue))
}
