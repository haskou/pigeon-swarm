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

use std::hint::black_box;

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::device_list::RemoteDevice;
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
        let device = self.active_holder(account_id, device_id)?;
        let target = TargetDevice {
            account_id: *account_id,
            device_id,
        };
        // The read connection, never `self.database.writer()`. Read for every
        // answer, so the pool query is not the part of a hit that a miss skips.
        let pool_state = black_box(pool::read_state(&self.database.reader(), &target)?);
        Ok(device.and_then(|device| {
            pool_state
                .filter(|state| state.writer_key == device.key().serialize())
                .map(|_| *device.key())
        }))
    }

    /// The active holder of `device_id` in the node's join of `account_id`.
    ///
    /// **Equal work (ADR 0021 sections 2.4 and 2.14).** A read that finds a
    /// join decodes it, key by key. An account with no join would skip that
    /// work, and the response time of a `ReadIntro` would tell a custodian
    /// (or any account whose list the node holds) from a stranger. So a miss
    /// reads one row of the pool table and decodes the stand-in join of
    /// [`StandInDeviceJoin`] with a lookup of the device in it, copies and
    /// decodes a stand-in list record (the hit does the same with the stored
    /// `record`, `StandInListRecord`), and drops all three (the row read
    /// stands for the read of the stored join row). The stand-in has the
    /// typical device count; a real join decodes in time proportional to its
    /// own count, a residual that is documented in the ADR.
    fn active_holder(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        device_id: DeviceId,
    ) -> Result<Option<RemoteDevice>, RecordStoreError> {
        let Some(join) = self.device_lists.join(account_id)? else {
            self.do_the_work_of_a_join(account_id, device_id)?;
            return Ok(None);
        };
        Ok(join.active_device(device_id))
    }

    /// The work a hit does that a miss would skip: the read of the stored join
    /// row (a point query on the primary key, here of the pool table because
    /// the account has no join row to read) and the decode of a join. What
    /// they return is dropped and the account stays unknown: the stand-in
    /// never turns into an answer.
    fn do_the_work_of_a_join(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        device_id: DeviceId,
    ) -> Result<(), RecordStoreError> {
        let target = TargetDevice {
            account_id: *account_id,
            device_id,
        };
        black_box(pool::read_state(&self.database.reader(), &target)?);
        self.stand_in_record.read_and_check();
        // A fault here is the node's own (the stand-in is made at open and
        // always decodes): log it, carrying no key or identifier, and answer
        // as for an unknown account.
        if let Err(error) = self.stand_in_join.decode_and_look_up(device_id) {
            tracing::error!(%error, "the custodian lookup stand-in join does not decode");
        }
        Ok(())
    }
}
