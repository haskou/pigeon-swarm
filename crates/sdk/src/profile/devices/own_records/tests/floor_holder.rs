// SPDX-License-Identifier: AGPL-3.0-only
//! A sibling key that a full list dropped below its floor is no holder of the
//! own account (ADR 0011 section 2.6, points 6 and 7.2; ADR 0027 section
//! 2.10), whichever own list still lists it: the kept list that adoption has
//! not replaced, or a list a node serves again. The own lists revoke a key by
//! the floor alone when it holds no entry of it and the floor covers the
//! `added_at` of the list that names the key. A key listed at or above the
//! floor stays a holder.

use pigeon_core::own_list::VerifiedOwnList;
use pigeon_crypto::{device_auth::DeviceAuthPublicKey, identity_records::device_list::DeviceSet};

use crate::{
    identifiers::DeviceAuthPublicKey as SdkKey,
    own_devices::OwnDeviceState,
    profile::own_observation::tests::{Scene, device, new_key},
    test_support::signing::live,
};

/// A profile that kept version 2, which lists this device and a sibling under
/// id 2, and learned the same list; the version and the `added_at` of the
/// sibling in it are returned too.
fn keeping_a_sibling() -> (Scene, DeviceAuthPublicKey, DeviceSet, u64) {
    let scene = Scene::new();
    scene.baseline();
    let sibling = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), sibling).unwrap();
    let list = scene.list(2, &devices);
    scene.receive(&list).unwrap();
    scene.keep_plain(&list).unwrap();
    let listed_at = kept_devices(&scene).added_at(&sibling).unwrap();
    (scene, sibling, devices, listed_at)
}

fn kept_devices(scene: &Scene) -> DeviceSet {
    scene
        .profile
        .published_records_crypto(&scene.account_id())
        .unwrap()
        .unwrap()
        .device_list_crypto()
        .devices()
        .clone()
}

/// The full list a node serves at version 50: this device alone, under the
/// checkpoint `(floor, 1)`. It holds no entry for the sibling.
fn full_list_without_the_sibling(scene: &Scene, floor: u64) -> Vec<u8> {
    scene.checkpoint_list(50, floor, 1, &[live(1, scene.own_key(), 1)])
}

fn verified(scene: &Scene, bytes: Vec<u8>) -> VerifiedOwnList {
    VerifiedOwnList::verify(bytes, &scene.keys()).unwrap()
}

/// Story 1: the observation step drops the sibling from the observed set at
/// once, and adoption is blocked, so the kept list still lists it active.
#[test]
fn a_sibling_a_full_list_dropped_below_its_floor_is_no_holder_while_the_kept_list_lists_it() {
    let (scene, sibling, _, listed_at) = keeping_a_sibling();
    assert!(scene.profile.own_holder(device(2)).unwrap().is_some());
    scene
        .receive(&full_list_without_the_sibling(&scene, listed_at + 1))
        .unwrap();

    let holder = scene.profile.own_holder(device(2)).unwrap();

    assert_eq!(
        kept_devices(&scene).added_at(&sibling),
        Some(listed_at),
        "the kept list still lists the sibling"
    );
    assert!(
        holder.is_none(),
        "the floor revokes the sibling: {holder:?}"
    );
}

/// Story 2: this device adopted the full list, and a node serves an old list
/// that lists the sibling active.
#[test]
fn a_sibling_the_kept_full_list_dropped_below_its_floor_is_no_holder_in_an_old_served_list() {
    let (scene, sibling, devices, listed_at) = keeping_a_sibling();
    let full = full_list_without_the_sibling(&scene, listed_at + 1);
    scene.receive(&full).unwrap();
    scene.keep_plain(&full).unwrap();
    let old = verified(&scene, scene.list(2, &devices));
    assert!(old.devices().added_at(&sibling).is_some());

    let holder = scene.profile.own_holder_in(old.list(), device(2)).unwrap();

    assert!(holder.is_none(), "the kept floor revokes the sibling");
}

/// A key listed at or above the floor is not revoked by it: the full list
/// omits the sibling, and its floor stops at the version that listed it.
#[test]
fn a_sibling_listed_at_the_floor_is_still_a_holder() {
    let (scene, _, devices, listed_at) = keeping_a_sibling();
    let full = full_list_without_the_sibling(&scene, listed_at);
    scene.receive(&full).unwrap();
    let old = verified(&scene, scene.list(2, &devices));

    assert!(
        scene.profile.own_holder(device(2)).unwrap().is_some(),
        "kept list"
    );
    assert!(
        scene
            .profile
            .own_holder_in(old.list(), device(2))
            .unwrap()
            .is_some(),
        "served list"
    );
}

/// The `devices` rows tell the same: the sibling is `Revoked` once the floor
/// covers it, and `Active` while the floor stops at its version.
#[test]
fn the_rows_show_a_sibling_a_floor_revoked_as_revoked_and_one_at_the_floor_as_active() {
    for (floor_above, expected) in [(1, OwnDeviceState::Revoked), (0, OwnDeviceState::Active)] {
        let (scene, sibling, _, listed_at) = keeping_a_sibling();
        scene
            .receive(&full_list_without_the_sibling(
                &scene,
                listed_at + floor_above,
            ))
            .unwrap();

        let rows = scene.profile.own_device_rows().unwrap();

        let row = rows
            .iter()
            .find(|row| *row.key() == SdkKey::from_crypto(sibling))
            .unwrap();
        assert_eq!(row.state(), expected, "floor {floor_above} above");
    }
}
