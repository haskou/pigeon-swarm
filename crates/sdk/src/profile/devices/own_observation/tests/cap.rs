// SPDX-License-Identifier: AGPL-3.0-only
//! A received list at the cap of 1 024 observed keys (ADR 0027 section 2.6, "At
//! the cap"): the keys the set cannot hold are covered by the one
//! `ObservationFull` record, which only `observe_received` can raise. A
//! verify-then-join drops those keys first.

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

#[test]
fn an_answer_to_a_replaced_change_leaves_the_new_one_pending() {
    use crate::profile::devices::own_observation::{AnswerError, ChangeId, NoticeAnswer};

    let scene = Scene::new();
    let revoked: Vec<DeviceAuthPublicKey> =
        (0..MAX_DEVICE_ENTRIES - 1).map(|_| new_key()).collect();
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
    let unheld = new_key();
    let mut next = crowded(&scene, &revoked[..MAX_DEVICE_ENTRIES - 2]);
    next.add(device(3), unheld).unwrap();
    scene.receive(&scene.list(2, &next)).unwrap();
    let first = ChangeId::from_store(scene.pending()[0].change_id());
    // A list of a higher version with another key the set cannot hold resets the one record.
    let mut later = crowded(&scene, &revoked[..MAX_DEVICE_ENTRIES - 3]);
    later.add(device(3), unheld).unwrap();
    later.add(device(4), new_key()).unwrap();
    scene.receive(&scene.list(3, &later)).unwrap();
    let second = ChangeId::from_store(scene.pending()[0].change_id());
    assert_ne!(first, second, "the reset record is a new change");
    assert_eq!(scene.kinds(), vec![OwnDeviceNoticeKind::ObservationFull]);

    assert_eq!(
        scene
            .profile
            .answer_own_device_list_change(first, NoticeAnswer::Mine),
        Err(AnswerError::UnknownChange)
    );

    assert_eq!(scene.pending().len(), 1, "the new change is still pending");
    assert_eq!(
        scene
            .profile
            .answer_own_device_list_change(second, NoticeAnswer::Mine),
        Ok(())
    );
}
