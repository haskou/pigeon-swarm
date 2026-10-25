// SPDX-License-Identifier: AGPL-3.0-only
//! Which devices this node is the intro custodian of (ADR 0021 section 2.7,
//! "Where"; PS-515): the node that holds the device's one-time prekey pool, that
//! is, a node to which the **active** device key has published a prekey batch
//! (ADR 0014 section 2.6 rule 1).
//!
//! **Reads only, through the read connections.** The answer is asked for every
//! `ReserveIntro`, `PutIntro` and `ReadIntro`, inside the intro service's lock,
//! while a `DeviceList` join may be committing on the writer. A WAL reader never
//! waits for that writer, so the lookup cannot queue behind a join commit and
//! the intro lock cannot be held waiting for it (the join's own purge hook
//! takes the intro lock under the writer: waiting the other way round would be
//! a deadlock).

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;

use super::store::SqliteBundleStore;
use crate::records::RecordStoreError;
use crate::records::prekeys::{TargetDevice, pool};

impl SqliteBundleStore {
    /// The device authentication key that is the active holder of `device_id`
    /// of `account_id` in this node's join of the `DeviceList`s **and** wrote
    /// the prekey pool this node holds for the device, or `None` when the
    /// account has no `IdentityDoc` or no list, the id has no active holder,
    /// the node holds no pool for it, or the pool is another key's (a key that
    /// stopped being the holder, whose pool a lost race left). The cases are
    /// not told apart.
    ///
    /// # Errors
    /// [`RecordStoreError::CorruptJoin`] and its kin when the account's stored
    /// state cannot be trusted, and [`RecordStoreError::Database`]; a custodian
    /// is never decided from state that cannot be read.
    pub fn custodian_key(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        device_id: DeviceId,
    ) -> Result<Option<DeviceAuthPublicKey>, RecordStoreError> {
        let Some(device) = self.device_lists.active_device(account_id, device_id)? else {
            return Ok(None);
        };
        let target = TargetDevice {
            account_id: *account_id,
            device_id,
        };
        // The read connection, never `self.database.writer()`.
        let pool_state = pool::read_state(&self.database.reader(), &target)?;
        Ok(pool_state
            .filter(|state| state.writer_key == device.key().serialize())
            .map(|_| *device.key()))
    }
}
