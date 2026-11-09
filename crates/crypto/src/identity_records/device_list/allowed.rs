// SPDX-License-Identifier: AGPL-3.0-only
//! The reload of a stored contact list: [`VerifiedDeviceList::restricted_to_allowed_pairs`]
//! keeps only the device pairs the caller allows, plus the revocations the
//! verifier already holds, so a reload can drop a listed key (a revoked
//! device's replacement, a standby key) without ever dropping a tombstone.
//!
//! The tombstone rule is the node's (`new_tombstones`, `with_tombstones`),
//! not a copy of it, exactly as in `learn`.

use std::collections::BTreeSet;

use pigeon_proto::identity_records::{DeviceEntry, DeviceState};

use super::{DeviceSet, DeviceStatus, VerifiedDeviceList};
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::RecordError;
use crate::identity_records::device_join::stale::{new_tombstones, with_tombstones};

impl VerifiedDeviceList {
    /// The held list reduced to the `allowed` device pairs, with the stored
    /// `revoked` entries applied and then the list's own tombstones kept while
    /// there is room: the list a verifier rebuilds from its profile (the
    /// device pairs it still trusts and the revocations it stored) after a
    /// reload.
    ///
    /// The result holds, in this order: (1) the `allowed` pairs as listed
    /// entries; (2) the `revoked` entries by the rule of
    /// [`Self::with_trusted_revocations`] (a key the result does not hold is
    /// added as revoked under the id given, and never becomes active); (3)
    /// the tombstones `self` already holds that (1) and (2) did not carry,
    /// in ascending key order, while the result has room under
    /// [`MAX_DEVICE_ENTRIES`](pigeon_proto::identity_records::MAX_DEVICE_ENTRIES)
    /// (the node's rule, so a revocation `self` holds is not forgotten by the
    /// reload unless the stored set already fills the list). Every other key
    /// of `self` is dropped. The account and the version of `self` are kept.
    ///
    /// **No signature is checked: the caller vouches for both sets.** They
    /// must be sets the verifier's own profile stored (SQLCipher-protected)
    /// after a verified list, never sets from the network or a peer. The
    /// result is a [`VerifiedDeviceList`], never a signer's own list
    /// (`VerifiedOwnList`): no key is taken and nothing is signed.
    ///
    /// # Errors
    ///
    /// [`RecordError::DeviceIdTaken`] if two allowed pairs share an id;
    /// [`RecordError::DeviceKeyKnown`] if two allowed pairs share a key, or an
    /// allowed key is also in `revoked` (one revoked and live key has no
    /// meaning); [`RecordError::UnknownDevice`] if an allowed pair is not
    /// listed by `self` under exactly that id, or `self` revokes its key (an
    /// active or standby key of the id is allowed);
    /// [`RecordError::DeviceListFull`] if the allowed pairs and the stored
    /// revoked entries together pass
    /// [`MAX_DEVICE_ENTRIES`](pigeon_proto::identity_records::MAX_DEVICE_ENTRIES):
    /// the result is refused, never truncated.
    pub fn restricted_to_allowed_pairs(
        &self,
        allowed: &[(DeviceId, DeviceAuthPublicKey)],
        revoked: &[(DeviceId, DeviceAuthPublicKey)],
    ) -> Result<Self, RecordError> {
        refuse_repeats_and_overlap(allowed, revoked)?;
        let kept = self.listed_entries_of(allowed)?;
        let stored: Vec<DeviceEntry> = revoked
            .iter()
            .map(|(device_id, key)| DeviceEntry {
                auth_public_key: key.serialize(),
                device_id: device_id.get(),
                state: DeviceState::Revoked,
            })
            .collect();
        let with_stored = with_tombstones(&kept, &stored)?;
        let own_tombstones = new_tombstones(&with_stored, &self.devices.entries());
        let entries = with_tombstones(&with_stored, &own_tombstones)?;
        Ok(Self::stored(
            self.account_id,
            self.version,
            DeviceSet::from_entries(&entries)?,
        ))
    }

    /// The listed record entries of `allowed`, each checked against the
    /// devices `self` lists: the key must be listed under exactly that id and
    /// not revoked.
    fn listed_entries_of(
        &self,
        allowed: &[(DeviceId, DeviceAuthPublicKey)],
    ) -> Result<Vec<DeviceEntry>, RecordError> {
        allowed
            .iter()
            .map(|(device_id, key)| match self.devices.status(key) {
                Some(DeviceStatus::Active(listed_id) | DeviceStatus::Standby(listed_id))
                    if listed_id == *device_id =>
                {
                    Ok(DeviceEntry {
                        auth_public_key: key.serialize(),
                        device_id: device_id.get(),
                        state: DeviceState::Listed,
                    })
                }
                _ => Err(RecordError::UnknownDevice),
            })
            .collect()
    }
}

/// Refuses an allowed set that repeats an id or a key, and an allowed key
/// that is also in the stored revoked entries.
fn refuse_repeats_and_overlap(
    allowed: &[(DeviceId, DeviceAuthPublicKey)],
    revoked: &[(DeviceId, DeviceAuthPublicKey)],
) -> Result<(), RecordError> {
    let mut ids = BTreeSet::new();
    let mut keys = BTreeSet::new();
    for (device_id, key) in allowed {
        if !ids.insert(device_id.get()) {
            return Err(RecordError::DeviceIdTaken(device_id.get()));
        }
        if !keys.insert(key.serialize()) {
            return Err(RecordError::DeviceKeyKnown);
        }
    }
    if revoked
        .iter()
        .any(|(_, key)| keys.contains(&key.serialize()))
    {
        return Err(RecordError::DeviceKeyKnown);
    }
    Ok(())
}
