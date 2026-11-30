// SPDX-License-Identifier: AGPL-3.0-only
//! The private prekeys the profile keeps for the device, kept apart
//! from the open chain: what `create-identity` hands the profile to hold, the
//! one pre-flight that a first publication still fits under the cap
//! (`pigeon_core::registration::PublicationRoom`), and the step that makes every held id a used id.

use pigeon_core::{
    account::BatchSigner,
    registration::{HeldPrekeysOverCap, PublicationRoom, one_time_prekey_batch},
};
use pigeon_crypto::{
    device::DeviceId, local_protection::RootKey, prekeys::PrivatePrekeys,
    registration_id::RegistrationId,
};
use pigeon_proto::directory::PrekeyBatch;
use pigeon_store::{
    database::Database,
    error::{PrekeyError, StoreError},
    prekey_ids::UsedPrekeyIds,
    private_prekeys,
};

use super::{Profile, pending_publication::with_claimed_ids};
use crate::error::SdkError;

/// The cap error of the store, for the one cap check of core.
fn over_cap(_: HeldPrekeysOverCap) -> StoreError {
    StoreError::Prekey(PrekeyError::HeldPrekeysOverCap)
}

impl Profile {
    /// Checks, before any id is drawn, that this device can publish
    /// `requested` more one-time prekeys, and returns the proof.
    ///
    /// A profile that holds no private prekeys yet can, up to the cap: a batch
    /// above it is refused here, before the list that carries it is built or
    /// sent. A profile that holds some cannot take a second set (see
    /// `pigeon_store::private_prekeys`), and says so with the cap error first
    /// when `requested` would also go above the cap.
    ///
    /// # Errors
    /// [`PrekeyError::HeldPrekeysOverCap`], [`PrekeyError::PrivatePrekeysAlreadyHeld`],
    /// and the errors of opening the held set.
    pub(crate) fn check_room_for_publication(
        &self,
        requested: usize,
    ) -> Result<PublicationRoom, StoreError> {
        let held = private_prekeys::load(
            &self.database,
            &self.root_key,
            self.device.registration_id(),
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

    /// Signs the first batch of the keys `room` was checked for for the node
    /// `node_peer_id` as batch number `sequence`, adds their private halves to
    /// `private`, and records every id drawn before the batch can be sent (ADR
    /// 0014 section 2.6 rule 4). The one place a first batch is signed.
    ///
    /// # Errors
    /// [`SdkError`] for a store failure while claiming ids, and the errors of
    /// `pigeon_core::registration::one_time_prekey_batch`.
    pub(crate) fn signed_first_batch(
        &self,
        room: PublicationRoom,
        signer: &BatchSigner<'_>,
        private: &mut PrivatePrekeys,
        (node_peer_id, sequence): (&[u8], u64),
    ) -> Result<PrekeyBatch, SdkError> {
        with_claimed_ids(self, |is_used| {
            one_time_prekey_batch(signer, private, node_peer_id, sequence, room, is_used)
        })
    }

    /// The private prekeys the profile holds, opened, for a publication that is
    /// sent again: the set whose public halves the kept batch
    /// names. Read before the first request, so a set that does not open sends
    /// nothing.
    ///
    /// # Errors
    /// [`PrekeyError::PrivatePrekeysChanged`] when none is held (the state said
    /// there were, so another handle removed them), the errors of opening the
    /// held set.
    pub(crate) fn load_held_private_prekeys(&self) -> Result<PrivatePrekeys, StoreError> {
        private_prekeys::load(
            &self.database,
            &self.root_key,
            self.device.registration_id(),
            self.device_id,
        )?
        .ok_or(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged))
    }
}

#[cfg(test)]
impl Profile {
    /// Seals `prekeys` under the root key and keeps them in the profile. Call
    /// it before the public halves are sent: if this fails nothing is sent, and
    /// if the send fails afterwards the keys are kept, which is safe.
    ///
    /// # Errors
    /// [`PrekeyError::PrivatePrekeysAlreadyHeld`] when the profile holds a set,
    /// [`StoreError::Protection`] when the set cannot be sealed,
    /// [`StoreError::Sqlite`].
    pub(crate) fn keep_private_prekeys(&self, prekeys: &PrivatePrekeys) -> Result<(), StoreError> {
        private_prekeys::keep(&self.database, &self.root_key, prekeys)
    }

    /// The ids of the one-time prekeys whose private halves the profile holds.
    pub(crate) fn held_one_time_prekey_ids(&self) -> Result<Vec<u32>, StoreError> {
        Ok(private_prekeys::load(
            &self.database,
            &self.root_key,
            self.device.registration_id(),
            self.device_id,
        )?
        .map(|held| held.one_time_prekey_ids())
        .unwrap_or_default())
    }
}

/// Makes every one-time prekey id the profile holds a used id, so an id whose
/// private key is held is never drawn again even if its used record is gone.
///
/// Called when the profile opens, after the device state proved the root key.
///
/// # Errors
/// [`PrekeyError::PrivatePrekeysDoNotOpen`] when the held set does not open for
/// this device, and the other errors of opening it and of recording ids.
pub(super) fn mark_held_ids_used(
    database: &Database,
    root_key: &RootKey,
    registration_id: RegistrationId,
    device_id: DeviceId,
) -> Result<(), StoreError> {
    let Some(held) = private_prekeys::load(database, root_key, registration_id, device_id)? else {
        return Ok(());
    };
    // Ids already recorded are left as they are.
    UsedPrekeyIds::default().record(database, held.one_time_prekey_ids())?;
    Ok(())
}
