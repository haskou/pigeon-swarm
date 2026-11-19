// SPDX-License-Identifier: AGPL-3.0-only
//! A received list at the cap of 1 024 observed keys (ADR 0027 section 2.6,
//! "At the cap"): the keys the set cannot hold are covered by the one
//! `ObservationFull` record, which only `observe_received` can raise
//! (SL-PS803-r4 C2-A). A verify-then-join drops those keys first.

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::{DeviceSet, observation::notice::OwnDeviceNoticeKind},
};
use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;

use super::{Scene, device, new_key};

/// A list of the own key and `revoked` keys, each listed and revoked under
/// one id (a revoked key frees its id).
fn crowded(scene: &Scene, revoked: &[DeviceAuthPublicKey]) -> DeviceSet {
    let mut devices = scene.first_devices();
    for key in revoked {
        devices.add(device(2), *key).unwrap();
        devices.revoke(key).unwrap();
    }
    devices
}

#[test]
fn at_the_cap_a_received_list_with_an_unheld_key_raises_observation_full() {
    let scene = Scene::new();
    let revoked: Vec<DeviceAuthPublicKey> =
        (0..MAX_DEVICE_ENTRIES - 1).map(|_| new_key()).collect();
    // The baseline holds 1 024 keys: the own key and 1 023 revoked ones.
    let baseline = scene.list(1, &crowded(&scene, &revoked));
    scene
        .profile
        .keep_created_records(
            &scene.account_id(),
            &scene.identity_doc(),
            &baseline,
            &crate::identity::AccountCreation::for_tests(),
        )
        .unwrap();
    assert_eq!(
        scene
            .profile
            .observed_device_set(&scene.account_id())
            .unwrap()
            .len(),
        MAX_DEVICE_ENTRIES
    );
    // A later list carries one key the set has no room for.
    let mut next = crowded(&scene, &revoked[..MAX_DEVICE_ENTRIES - 2]);
    next.add(device(3), new_key()).unwrap();

    scene.receive(&scene.list(2, &next)).unwrap();

    assert_eq!(scene.kinds(), vec![OwnDeviceNoticeKind::ObservationFull]);
}
