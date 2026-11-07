// SPDX-License-Identifier: AGPL-3.0-only
//! The tombstones of a `DeviceList` that is not newer than the node's floor
//! (ADR 0014 section 2.4, "Revocations that arrive below the floor", amendment
//! PS-318): which of them are new, and the join with them applied. Pure
//! functions over the join's entries; no signature is checked here, and the
//! caller decides when to compute and when to apply. The node's join and a
//! contact's `VerifiedDeviceList` (ADR 0011 section 2.6, merge list, point 6, PS-347) both
//! call them, so nodes and clients run one rule.

use std::collections::BTreeMap;

use pigeon_proto::identity_records::{
    DEVICE_AUTH_PUBLIC_KEY_BYTES, DeviceEntry, DeviceState, MAX_DEVICE_ENTRIES,
};

use crate::error::RecordError;

/// The bytes of a device key, the order of the entries.
type KeyBytes = [u8; DEVICE_AUTH_PUBLIC_KEY_BYTES];

/// What one entry of a received list is to a held set of keys: the lookup
/// that the stale step ([`new_tombstones`]) and the observation step's
/// evidence test (`device_list::observation`, ADR 0027 section 2.2 step 2)
/// share, so nodes, contacts and the own device run one code for "what in
/// this list is new".
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in crate::identity_records) enum Novelty {
    /// The held set already has the key in this state or a later one
    /// (listed or revoked as listed, revoked as revoked), under the same
    /// device id or a smaller one: nothing new.
    Known,
    /// The entry revokes a key the held set has as listed, whatever its id.
    RevokesListed,
    /// The held set does not have the key.
    NewKey,
    /// The entry's state brings nothing new, but its device id is smaller
    /// than the held one (ADR 0027 section 2.2 step 2: evidence for the
    /// observed set). The stale step treats it like [`Self::Known`]: a stale
    /// list gives no id (ADR 0011 section 2.6, merge list, point 6.2).
    LowerId,
}

/// The state and device id of every held key, for [`Novelty`] lookups.
pub(in crate::identity_records) struct HeldStates(BTreeMap<KeyBytes, (DeviceState, u8)>);

impl HeldStates {
    /// The states and ids of `held`'s entries.
    pub(in crate::identity_records) fn of(held: &[DeviceEntry]) -> Self {
        Self(
            held.iter()
                .map(|entry| (entry.auth_public_key, (entry.state, entry.device_id)))
                .collect(),
        )
    }

    /// How many new keys the held set has room for under
    /// [`MAX_DEVICE_ENTRIES`].
    pub(in crate::identity_records) fn room(&self) -> usize {
        MAX_DEVICE_ENTRIES.saturating_sub(self.0.len())
    }

    /// What `entry` is to the held set. A revocation of a key held as listed
    /// is reported as one whatever its id, so no tombstone is lost to the
    /// lower-id outcome, which applies only when the state brings nothing.
    pub(in crate::identity_records) fn novelty(&self, entry: &DeviceEntry) -> Novelty {
        match (self.0.get(&entry.auth_public_key), entry.state) {
            (None, _) => Novelty::NewKey,
            (Some((DeviceState::Listed, _)), DeviceState::Revoked) => Novelty::RevokesListed,
            (Some((_, held_id)), _) if entry.device_id < *held_id => Novelty::LowerId,
            (Some(_), _) => Novelty::Known,
        }
    }
}

/// The entries of `received` that revoke something `held` does not yet have
/// revoked, in ascending key order, as read from the list: a key `held` has as
/// not revoked, and a key `held` does not have, as far as `held` has room for
/// new keys under [`MAX_DEVICE_ENTRIES`] (the first ones in key order; the
/// rest are dropped, and a join at the cap never adds a key anyway, ADR 0011
/// section 2.6, merge list, point 5). Listed entries are never new: a stale list adds
/// nothing.
pub(in crate::identity_records) fn new_tombstones(
    held: &[DeviceEntry],
    received: &[DeviceEntry],
) -> Vec<DeviceEntry> {
    let states = HeldStates::of(held);
    let mut room = states.room();
    let mut tombstones = Vec::new();
    for entry in received
        .iter()
        .filter(|entry| entry.state == DeviceState::Revoked)
    {
        match states.novelty(entry) {
            Novelty::RevokesListed => tombstones.push(*entry),
            Novelty::NewKey if room > 0 => {
                room -= 1;
                tombstones.push(*entry);
            }
            // Already revoked (a lower id included: a stale list gives no
            // id), or no room for a key the join does not hold.
            Novelty::Known | Novelty::LowerId | Novelty::NewKey => {}
        }
    }
    tombstones
}

/// `held` with `tombstones` applied: a key it has is marked revoked and keeps
/// its id (the list's id is not taken); a key it does not have is added as a
/// revoked entry under the id the list gives it. Nothing else changes.
///
/// # Errors
///
/// [`RecordError::DeviceListFull`] if the result would pass
/// [`MAX_DEVICE_ENTRIES`] (the tombstones were computed against another join).
pub(in crate::identity_records) fn with_tombstones(
    held: &[DeviceEntry],
    tombstones: &[DeviceEntry],
) -> Result<Vec<DeviceEntry>, RecordError> {
    let mut entries: BTreeMap<KeyBytes, DeviceEntry> = held
        .iter()
        .map(|entry| (entry.auth_public_key, *entry))
        .collect();
    for tombstone in tombstones {
        entries
            .entry(tombstone.auth_public_key)
            .and_modify(|entry| entry.state = DeviceState::Revoked)
            .or_insert(*tombstone);
    }
    if entries.len() > MAX_DEVICE_ENTRIES {
        return Err(RecordError::DeviceListFull);
    }
    Ok(entries.into_values().collect())
}
