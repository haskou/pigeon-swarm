// SPDX-License-Identifier: AGPL-3.0-only
//! Row P1: the rotation of a pair that is due, in one synchronous function.
//!
//! The seed is opened here, through `Profile::stored_account`, and only when the
//! rotation is due. The account and the identity private key are dropped before
//! the function returns, so no await ever holds them; what leaves is the signed
//! bundle, which is public (ADR 0014 section 2.6.1).

use pigeon_core::registration::{
    resign::{SignedFloor, successor},
    rotation_record::RotationRecord,
};
use pigeon_crypto::prekeys::PrivatePrekeys;
use pigeon_proto::directory::DeviceBundle;
use pigeon_store::{
    error::{PrekeyError, StoreError},
    private_prekeys::HeldPrekeys,
};

use super::{RECORD_NAME, RotationError, between_read_and_write};
use crate::{
    error::SdkError,
    profile::{
        Profile, ProfileError,
        pending_publication::{
            exits::publication_changed, new_batch::directory_error, publication_stamp_seconds,
            signed_floor::StoredFloor,
        },
    },
};

impl Profile {
    /// Rotates the pair of `held`, signs the new pair's bundle at the version
    /// after `floor`, and writes the sealed set, rotation record and raised
    /// counter in one transaction; returns the record to send, or `None` when
    /// the counter has no successor (nothing is signed or written). Errors:
    /// [`RotationError::Profile`].
    pub(super) fn rotate_and_keep(
        &self,
        held: HeldPrekeys,
        floor: &StoredFloor,
    ) -> Result<Option<RotationRecord>, RotationError> {
        let Some(version) = successor(floor.floor.bundle_version) else {
            return Ok(None);
        };
        let HeldPrekeys {
            sealed,
            mut prekeys,
        } = held;
        let rotated_at = publication_stamp_seconds(&*self.wall_clock)?;
        let bundle = self.sign_rotated_bundle(&mut prekeys, version)?;
        let record = RotationRecord::new(rotated_at, bundle);
        let encoded = record.encode()?;
        let stored_record = self.database.get(RECORD_NAME)?;
        let raised = SignedFloor {
            bundle_version: version,
            batch_sequence: floor.floor.batch_sequence,
        };
        between_read_and_write();
        self.database
            .transaction(|transaction| {
                self.vault.replace_prekeys_in(
                    transaction,
                    self.signer().registration_id(),
                    self.crypto_device_id(),
                    &sealed,
                    &prekeys,
                )?;
                let written = match &stored_record {
                    Some(old) => transaction.replace_if(RECORD_NAME, old, &encoded)?,
                    None => transaction.put_if_absent(RECORD_NAME, &encoded)?,
                };
                if !written {
                    return Err(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged));
                }
                floor.raise_in(transaction, raised)
            })
            .map_err(|error| RotationError::Profile(publication_changed(error)))?;
        Ok(Some(record))
    }

    /// Rotates `prekeys` and signs the bundle of the new pair at `version`, with
    /// the keys of the account the profile keeps. The account and the identity
    /// key are dropped when this returns.
    fn sign_rotated_bundle(
        &self,
        prekeys: &mut PrivatePrekeys,
        version: u64,
    ) -> Result<DeviceBundle, RotationError> {
        let signer = self.permitted_signer().map_err(RotationError::Sdk)?;
        let account = self.stored_account()?;
        let public = {
            let identity = account.identity().map_err(ProfileError::from)?;
            prekeys
                .rotate_static_prekeys(&identity, &*self.wall_clock)
                .map_err(ProfileError::from)?
        };
        let keys = account.keys().map_err(SdkError::from)?;
        signer
            .device_bundle(keys, version, &public)
            .map_err(|error| RotationError::Sdk(directory_error(error)))
    }
}
