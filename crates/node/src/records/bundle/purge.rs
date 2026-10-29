// SPDX-License-Identifier: AGPL-3.0-only
//! The [`DevicePurge`] of the bundle and prekey store (ADR 0014 section 2.6:
//! "the node deletes the bundle and the pool of a key as soon as an accepted
//! `DeviceList` makes that key no longer the active holder of its id").
//!
//! **It only deletes, and only through the lent transaction.** It never
//! commits, rolls back or begins a transaction, and never writes to a table
//! other than the bundle and the pool of the key: the `DeviceList` write that
//! calls it commits or rolls back with it. It has no state and no connection
//! of its own, so the `DeviceList` store can be opened before the bundle store
//! (which needs the `DeviceList` store to authorize writers).

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;

use super::schema::delete_written_by;
use crate::records::RecordStoreError;
use crate::records::delete_guard;
use crate::records::device_list::{DevicePurge, PurgeScope};
use crate::records::prekeys::pool;

/// Purges the bundle and the pool that a revoked key wrote.
#[derive(Clone, Copy, Debug, Default)]
pub struct BundlePurge;

impl DevicePurge for BundlePurge {
    fn purge(
        &self,
        scope: &PurgeScope<'_>,
        account_id: &AccountId,
        device_id: DeviceId,
        key: &DeviceAuthPublicKey,
    ) -> Result<(), RecordStoreError> {
        let account = account_id.as_bytes();
        let key = key.serialize();
        // The caller's transaction is a purge helper: the delete guards let it
        // delete, and no other transaction may. The flag is cleared before this
        // returns; the caller's commit or rollback decides whether the deletes
        // stay.
        delete_guard::with_deletes(scope.connection(), || {
            // Keyed by the writer: an id that already has a new holder keeps the
            // new holder's rows.
            delete_written_by(scope.connection(), account, device_id.get(), &key)?;
            pool::delete_written_by(scope.connection(), account, device_id.get(), &key)
        })
    }
}
