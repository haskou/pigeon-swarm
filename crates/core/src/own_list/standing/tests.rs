// SPDX-License-Identifier: AGPL-3.0-only
//! The standing verdicts of rows D12, D13 and D16 of the state table (spec
//! section 3.2.1), on sets of devices built here with real keys.

use pigeon_crypto::{
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::device_list::{DeviceSet, DeviceStatus},
};

use super::{OwnKeyStanding, SigningRefusal, Standing, refuse_signing, standing_of};

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

fn new_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// A key larger than `around`, in byte order.
fn key_larger_than(around: &DeviceAuthPublicKey) -> DeviceAuthPublicKey {
    loop {
        let candidate = new_key();
        if candidate.serialize() > around.serialize() {
            return candidate;
        }
    }
}

/// A key smaller than `around`, in byte order.
fn key_smaller_than(around: &DeviceAuthPublicKey) -> DeviceAuthPublicKey {
    loop {
        let candidate = new_key();
        if candidate.serialize() < around.serialize() {
            return candidate;
        }
    }
}

/// The set of these entries (id, key, revoked). Two keys under one id come from
/// two devices linked concurrently, so each entry is its own set and the sets
/// are joined, as lists of different devices are.
fn set_of(entries: &[(u8, DeviceAuthPublicKey, bool)]) -> DeviceSet {
    let mut devices = DeviceSet::new();
    for (device, key, revoked) in entries {
        let mut single = DeviceSet::new();
        single.add(id(*device), *key).unwrap();
        if *revoked {
            single.revoke(key).unwrap();
        }
        devices = devices.merge(&single).unwrap();
    }
    devices
}

/// The standing of a key is its status in the set: a key the set does not list
/// is unlisted, a revoked one is removed. Kills: a status mapped to another
/// standing in `OwnKeyStanding::of`.
#[test]
fn the_standing_of_a_key_follows_its_status_in_the_set() {
    let device = id(1);

    assert_eq!(OwnKeyStanding::of(None), OwnKeyStanding::Unlisted);
    assert_eq!(
        OwnKeyStanding::of(Some(DeviceStatus::Active(device))),
        OwnKeyStanding::Active
    );
    assert_eq!(
        OwnKeyStanding::of(Some(DeviceStatus::Standby(device))),
        OwnKeyStanding::Standby
    );
    assert_eq!(
        OwnKeyStanding::of(Some(DeviceStatus::Revoked(device))),
        OwnKeyStanding::Removed
    );
}

/// The one rule over every standing: a standby key signs only the revocation of
/// its own key, a removed key nothing (not even that), an active or unlisted
/// key anything. Kills: a standby key that signs for another key, one that
/// cannot revoke its own key, a removed key that may revoke itself, an active
/// or unlisted key that is refused.
#[test]
fn the_rule_lets_a_standby_key_revoke_only_itself_and_a_removed_key_nothing() {
    assert_eq!(refuse_signing(OwnKeyStanding::Standby, true), Ok(()));
    assert_eq!(
        refuse_signing(OwnKeyStanding::Standby, false),
        Err(SigningRefusal::OwnKeyStandby)
    );
    for revoking_own_key in [true, false] {
        assert_eq!(
            refuse_signing(OwnKeyStanding::Removed, revoking_own_key),
            Err(SigningRefusal::OwnDeviceRemoved)
        );
        for signs in [OwnKeyStanding::Active, OwnKeyStanding::Unlisted] {
            assert_eq!(refuse_signing(signs, revoking_own_key), Ok(()));
        }
    }
}

/// The standing of a standby key: a larger key that holds its id puts it on
/// standby in the set, and `OwnKeyStanding::of` reads that status.
#[test]
fn a_larger_key_on_the_own_id_makes_the_own_key_standby() {
    let own = new_key();
    let usurper = key_larger_than(&own);
    let set = set_of(&[(1, own, false), (1, usurper, false)]);

    assert_eq!(
        OwnKeyStanding::of(set.status(&own)),
        OwnKeyStanding::Standby
    );
    assert_eq!(
        OwnKeyStanding::of(set.status(&usurper)),
        OwnKeyStanding::Active
    );
}

/// The four standings of a key among the keys of a set, for the device id 2:
/// a key listed under another id, or not at all, is absent; a revoked key beside
/// it shares nothing. Kills: two standings swapped, a key under another id read
/// as present, a revoked neighbour read as shared, a larger or a smaller
/// neighbour that does not share the id.
#[test]
fn the_standing_of_a_key_tells_revoked_shared_absent_and_alone_apart() {
    let mine = new_key();
    let smaller = key_smaller_than(&mine);
    let larger = key_larger_than(&mine);
    let standing =
        |entries: &[(u8, DeviceAuthPublicKey, bool)]| standing_of(&set_of(entries), id(2), &mine);

    assert_eq!(standing(&[(2, mine, false)]), Standing::Alone);
    assert_eq!(standing(&[(2, mine, true)]), Standing::Revoked);
    assert_eq!(standing(&[(1, new_key(), false)]), Standing::Absent);
    // Listed, but under another id than the device's: not listed as this device.
    assert_eq!(standing(&[(3, mine, false)]), Standing::Absent);
    assert_eq!(
        standing(&[(2, mine, false), (2, smaller, false)]),
        Standing::Shared
    );
    assert_eq!(
        standing(&[(2, mine, false), (2, larger, false)]),
        Standing::Shared
    );
    // A revoked key beside it shares nothing.
    assert_eq!(
        standing(&[(2, mine, false), (2, larger, true)]),
        Standing::Alone
    );
}
