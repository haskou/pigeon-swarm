// SPDX-License-Identifier: AGPL-3.0-only
//! The device id a new device of an existing account takes (spec section 3.2;
//! ADR 0025 A9; ADR 0011 section 2.6, merge list, points 2 and 4).
//!
//! The first device of an account is device 1 ([`crate::account::FIRST_DEVICE_ID`]).
//! A device that is added later, by linking or by recovery from the seed, takes
//! the lowest **free** id in the join of the account's verified `DeviceList`s.
//! The caller chooses it once, before it signs `DeviceList` v+1, and keeps it
//! in its profile: it is never recomputed.

use pigeon_crypto::{device::DeviceId, identity_records::device_list::DeviceSet};

use crate::error::CoreError;

/// Highest device id libsignal accepts (`DeviceId` accepts `1..=127`).
const HIGHEST_DEVICE_ID: u8 = 127;

/// The lowest device id that no active key of `devices` holds.
///
/// A standby key holds the same id as the active key that outranks it, so
/// looking at the active keys covers every id that is taken. An id whose
/// holders are all revoked is free again (ADR 0011 section 2.6, merge list, point 2). An
/// empty set gives the first id.
///
/// # Errors
/// [`CoreError::NoFreeDeviceId`] when all 127 ids have an active holder.
pub fn lowest_free_device_id(devices: &DeviceSet) -> Result<DeviceId, CoreError> {
    let taken: Vec<DeviceId> = devices.active().into_iter().map(|(id, _)| id).collect();
    (1..=HIGHEST_DEVICE_ID)
        .map(DeviceId::new)
        .filter_map(Result::ok)
        .find(|candidate| !taken.contains(candidate))
        .ok_or(CoreError::NoFreeDeviceId)
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};

    use super::*;

    fn key() -> DeviceAuthPublicKey {
        DeviceAuthKey::generate_for_tests()
            .unwrap()
            .public_key()
            .unwrap()
    }

    fn id(value: u8) -> DeviceId {
        DeviceId::new(value).unwrap()
    }

    #[test]
    fn an_account_with_no_device_gives_the_first_id() {
        assert_eq!(lowest_free_device_id(&DeviceSet::new()).unwrap(), id(1));
    }

    #[test]
    fn the_second_device_takes_id_two() {
        let mut devices = DeviceSet::new();
        devices.add(id(1), key()).unwrap();
        assert_eq!(lowest_free_device_id(&devices).unwrap(), id(2));
    }

    #[test]
    fn a_gap_below_the_highest_id_is_filled_first() {
        let mut devices = DeviceSet::new();
        devices.add(id(1), key()).unwrap();
        devices.add(id(3), key()).unwrap();
        assert_eq!(lowest_free_device_id(&devices).unwrap(), id(2));
    }

    #[test]
    fn the_id_of_a_revoked_device_is_free_again() {
        let mut devices = DeviceSet::new();
        let first = key();
        devices.add(id(1), first).unwrap();
        devices.add(id(2), key()).unwrap();
        devices.revoke(&first).unwrap();
        assert_eq!(lowest_free_device_id(&devices).unwrap(), id(1));
    }

    #[test]
    fn an_id_held_only_by_a_standby_key_next_to_an_active_one_stays_taken() {
        // Two keys listed under id 1 (linked at the same time): one is active,
        // the other standby, and the id is taken either way.
        let mut devices = DeviceSet::new();
        let (first, second) = (key(), key());
        let mut other = DeviceSet::new();
        devices.add(id(1), first).unwrap();
        other.add(id(1), second).unwrap();
        let merged = devices.merge(&other).unwrap();
        assert_eq!(merged.active().len(), 1);
        assert_eq!(lowest_free_device_id(&merged).unwrap(), id(2));
    }

    #[test]
    fn an_account_with_all_127_ids_taken_has_no_free_id() {
        let mut devices = DeviceSet::new();
        for value in 1..=127 {
            devices.add(id(value), key()).unwrap();
        }
        assert_eq!(
            lowest_free_device_id(&devices),
            Err(CoreError::NoFreeDeviceId)
        );
    }
}
