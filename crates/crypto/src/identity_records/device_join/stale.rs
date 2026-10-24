// SPDX-License-Identifier: AGPL-3.0-only
//! The tombstones of a `DeviceList` that is not newer than the node's floor
//! (ADR 0014 section 2.4, "Revocations that arrive below the floor", amendment
//! PS-318): which of them are new, and the join with them applied. Pure
//! functions over the join's entries; no signature is checked here, and the
//! caller decides when to compute and when to apply. The node's join and a
//! contact's `VerifiedDeviceList` (ADR 0011 section 2.6 point 6, PS-347) both
//! call them, so nodes and clients run one rule.

use std::collections::BTreeMap;

use pigeon_proto::identity_records::{
    DEVICE_AUTH_PUBLIC_KEY_BYTES, DeviceEntry, DeviceState, MAX_DEVICE_ENTRIES,
};

use crate::error::RecordError;

/// The bytes of a device key, the order of the entries.
type KeyBytes = [u8; DEVICE_AUTH_PUBLIC_KEY_BYTES];

/// The entries of `received` that revoke something `held` does not yet have
/// revoked, in ascending key order, as read from the list: a key `held` has as
/// not revoked, and a key `held` does not have, as far as `held` has room for
/// new keys under [`MAX_DEVICE_ENTRIES`] (the first ones in key order; the
/// rest are dropped, and a join at the cap never adds a key anyway, ADR 0011
/// section 2.6 point 5). Listed entries are never new: a stale list adds
/// nothing.
pub(in crate::identity_records) fn new_tombstones(
    held: &[DeviceEntry],
    received: &[DeviceEntry],
) -> Vec<DeviceEntry> {
    let states: BTreeMap<KeyBytes, DeviceState> = held
        .iter()
        .map(|entry| (entry.auth_public_key, entry.state))
        .collect();
    let mut room = MAX_DEVICE_ENTRIES.saturating_sub(held.len());
    let mut tombstones = Vec::new();
    for entry in received
        .iter()
        .filter(|entry| entry.state == DeviceState::Revoked)
    {
        match states.get(&entry.auth_public_key) {
            Some(DeviceState::Listed) => tombstones.push(*entry),
            None if room > 0 => {
                room -= 1;
                tombstones.push(*entry);
            }
            // Already revoked, or no room for a key the join does not hold.
            Some(DeviceState::Revoked) | None => {}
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
