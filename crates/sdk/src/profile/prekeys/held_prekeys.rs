// SPDX-License-Identifier: AGPL-3.0-only
//! The private prekeys the profile keeps for the device, kept apart
//! from the open chain: what `create-identity` hands the profile to hold, the
//! one pre-flight that a first publication still fits under the cap
//! (`pigeon_core::registration::PublicationRoom`), and the step that makes every held id a used id.

use pigeon_core::registration::{HeldPrekeysOverCap, PublicationRoom};
use pigeon_crypto::{device::DeviceId, prekeys::PrivatePrekeys, registration_id::RegistrationId};
use pigeon_proto::directory::PrekeyBatch;
use pigeon_store::{
    database::Database,
    error::{PrekeyError, StoreError},
    prekey_ids::UsedPrekeyIds,
};

use super::Profile;
use crate::error::SdkError;
use crate::profile::{
    capability::{BatchOrder, PermittedSigner, Vault},
    pending_publication::with_claimed_ids,
};

/// The cap error of the store, for the one cap check of core.
fn over_cap(_: HeldPrekeysOverCap) -> StoreError {
    StoreError::Prekey(PrekeyError::HeldPrekeysOverCap)
}

impl Profile {
    /// Checks, before any id is drawn, that this device can publish `requested`
    /// more one-time prekeys, and returns the proof: a profile with no private
    /// prekeys can, up to the cap; one that holds some cannot take a second
    /// set. Errors: `HeldPrekeysOverCap` (first when `requested` also exceeds
    /// it), `PrivatePrekeysAlreadyHeld`, and those of opening the held set.
    pub(crate) fn check_room_for_publication(
        &self,
        requested: usize,
    ) -> Result<PublicationRoom, StoreError> {
        let held = self.vault.private_prekeys(
            &self.database,
            self.signer.registration_id(),
            self.device_id,
        )?;
        match held {
            None => PublicationRoom::check(0, requested).map_err(over_cap),
            Some(held) => {
                if let Err(over) =
                    PublicationRoom::check(held.one_time_prekey_ids().len(), requested)
                {
                    return Err(over_cap(over));
                }
                Err(StoreError::Prekey(PrekeyError::PrivatePrekeysAlreadyHeld))
            }
        }
    }

    /// Signs the first batch of the keys `room` was checked for, for
    /// `node_peer_id` as batch `sequence`, adds their private halves to
    /// `private` and records every id drawn before the batch is sent (ADR 0014
    /// section 2.6 rule 4); the one place a first batch is signed. Errors: a
    /// store failure claiming ids, `one_time_prekey_batch`.
    pub(crate) fn signed_first_batch(
        &self,
        room: PublicationRoom,
        signer: PermittedSigner<'_>,
        private: &mut PrivatePrekeys,
        (node_peer_id, sequence): (&[u8], u64),
    ) -> Result<PrekeyBatch, SdkError> {
        let order = BatchOrder {
            node_peer_id,
            sequence,
            room,
        };
        with_claimed_ids(self, |is_used| {
            signer.one_time_prekeys(order, private, is_used)
        })
    }

    /// The private prekeys the profile holds, opened, for a publication sent
    /// again: the set whose public halves the kept batch names, read before the
    /// first request so a set that does not open sends nothing. Errors:
    /// `PrivatePrekeysChanged` when none is held, and those of opening the held
    /// set.
    pub(crate) fn load_held_private_prekeys(&self) -> Result<PrivatePrekeys, StoreError> {
        self.vault
            .private_prekeys(
                &self.database,
                self.signer.registration_id(),
                self.device_id,
            )?
            .ok_or(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged))
    }
}

#[cfg(test)]
impl Profile {
    /// Seals `prekeys` under the root key and keeps them in the profile, before
    /// the public halves are sent: if this fails nothing is sent, and a failed
    /// send afterwards keeps the keys, which is safe. Errors:
    /// `PrivatePrekeysAlreadyHeld`, [`StoreError::Protection`],
    /// [`StoreError::BackendFault`].
    pub(crate) fn keep_private_prekeys(&self, prekeys: &PrivatePrekeys) -> Result<(), StoreError> {
        self.vault.keep_prekeys(&self.database, prekeys)
    }

    /// The ids of the one-time prekeys whose private halves the profile holds.
    pub(crate) fn held_one_time_prekey_ids(&self) -> Result<Vec<u32>, StoreError> {
        Ok(self
            .vault
            .private_prekeys(
                &self.database,
                self.signer.registration_id(),
                self.device_id,
            )?
            .map(|held| held.one_time_prekey_ids())
            .unwrap_or_default())
    }
}

/// Makes every one-time prekey id the profile holds a used id, so an id whose
/// private key is held is never drawn again even if its used record is gone;
/// called at open, after the device state proved the root key. Errors:
/// `PrivatePrekeysDoNotOpen`, and those of opening the set and recording ids.
pub(in crate::profile) fn mark_held_ids_used(
    database: &Database,
    vault: &Vault,
    registration_id: RegistrationId,
    device_id: DeviceId,
) -> Result<(), StoreError> {
    let Some(held) = vault.private_prekeys(database, registration_id, device_id)? else {
        return Ok(());
    };
    // Ids already recorded are left as they are.
    UsedPrekeyIds::default().record(database, held.one_time_prekey_ids())?;
    Ok(())
}
