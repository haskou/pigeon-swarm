// SPDX-License-Identifier: AGPL-3.0-only
//! Reading the kept record while a retired pair is held (spec 3.2.1 row P2).
//!
//! The step sends the stored bytes unchanged, so it reads them strictly first
//! and without the seed: the record names the own account and device key, and
//! the held set vouches for the identity key and the current pair
//! (`PrivatePrekeys::holds_current_static_bundle`, ADR 0014 section 2.6.1).

use pigeon_crypto::prekeys::PrivatePrekeys;

use super::{OwnBundle, RECORD_NAME, RotationError, RotationRecord};
use crate::profile::{Profile, ProfileError, pending_publication::signed_floor::StoredFloor};

impl Profile {
    /// The record of the last rotation, strictly read for this device against
    /// `prekeys` and the signed counter in `floor`.
    ///
    /// # Errors
    /// [`RotationError::RecordMissing`] when no record is stored (a retired pair
    /// is held, so the rotation that made it wrote one);
    /// [`RotationError::RecordMalformed`] for any other shape; the store's
    /// errors and the device key's.
    pub(super) fn kept_record(
        &self,
        prekeys: &PrivatePrekeys,
        floor: &StoredFloor,
    ) -> Result<RotationRecord, RotationError> {
        let stored = self
            .database
            .get(RECORD_NAME)?
            .ok_or(RotationError::RecordMissing)?;
        let device_key = self
            .device()
            .auth_key()
            .public_key()
            .map_err(ProfileError::from)?;
        let own = OwnBundle {
            account_id: *self.account_id.as_bytes(),
            device_id: self.device_id().get(),
            device_auth_public_key: device_key.serialize(),
            signed_bundle_version: floor.floor.bundle_version,
        };
        RotationRecord::decode(&stored, &own, prekeys)
    }
}
