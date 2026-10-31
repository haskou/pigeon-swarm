// SPDX-License-Identifier: AGPL-3.0-only
//! What a standby or removed device may do (ADR 0011 section 2.6 point 4; ADR
//! 0027 sections 2.3 and 2.4; card PS-804): a standby device links nothing and
//! revokes no other device, and may revoke its own key; a removed device
//! signs nothing.

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::{DeviceSet, VerifiedDeviceList},
};

use super::OwnKeyStanding;
use crate::{
    error::SdkError,
    profile::own_observation::tests::{Scene, new_key},
};

fn verified(scene: &Scene, version: u64, devices: &DeviceSet) -> VerifiedDeviceList {
    VerifiedDeviceList::verify(&scene.list(version, devices), &scene.keys(), None).unwrap()
}

fn key_larger_than(key: &DeviceAuthPublicKey) -> DeviceAuthPublicKey {
    loop {
        let candidate = new_key();
        if candidate.serialize() > key.serialize() {
            return candidate;
        }
    }
}

/// A scene whose own key is listed at its id, and a list in which a larger key
/// holds that id: the join makes the own key standby.
fn standby() -> (Scene, VerifiedDeviceList, DeviceAuthPublicKey) {
    let scene = Scene::new();
    scene.baseline();
    let usurper = key_larger_than(&scene.own_key());
    let mut devices = DeviceSet::new();
    devices.add(scene.own_id(), usurper).unwrap();
    let list = verified(&scene, 2, &devices);
    (scene, list, usurper)
}

#[test]
fn a_larger_key_on_the_own_id_makes_the_own_key_standby() {
    let (scene, list, _) = standby();

    let standing = scene
        .profile
        .own_key_standing(&scene.account_id(), &[&list]);

    assert_eq!(standing, Ok(OwnKeyStanding::Standby));
}

#[test]
fn a_standby_device_refuses_to_link_with_a_typed_error() {
    let (scene, list, _) = standby();

    let result = scene
        .profile
        .refuse_linking_unless_active(&scene.account_id(), &[&list]);

    assert_eq!(result, Err(SdkError::OwnKeyStandby));
}

#[test]
fn a_standby_device_refuses_to_revoke_another_device_with_a_typed_error() {
    let (scene, list, usurper) = standby();

    let result =
        scene
            .profile
            .refuse_revoking_unless_allowed(&scene.account_id(), &[&list], &usurper);

    assert_eq!(result, Err(SdkError::OwnKeyStandby));
}

#[test]
fn a_standby_device_may_revoke_its_own_key() {
    let (scene, list, _) = standby();

    let result = scene.profile.refuse_revoking_unless_allowed(
        &scene.account_id(),
        &[&list],
        &scene.own_key(),
    );

    assert_eq!(result, Ok(()));
}

#[test]
fn an_active_device_links_and_revokes() {
    let scene = Scene::new();
    scene.baseline();
    let other = new_key();

    assert_eq!(
        scene.profile.own_key_standing(&scene.account_id(), &[]),
        Ok(OwnKeyStanding::Active)
    );
    assert_eq!(
        scene
            .profile
            .refuse_linking_unless_active(&scene.account_id(), &[]),
        Ok(())
    );
    assert_eq!(
        scene
            .profile
            .refuse_revoking_unless_allowed(&scene.account_id(), &[], &other),
        Ok(())
    );
}

#[test]
fn a_removed_device_links_and_revokes_nothing() {
    let scene = Scene::new();
    scene.baseline();
    let mut devices = scene.first_devices();
    devices.revoke(&scene.own_key()).unwrap();
    let list = verified(&scene, 2, &devices);

    assert_eq!(
        scene
            .profile
            .refuse_linking_unless_active(&scene.account_id(), &[&list]),
        Err(SdkError::OwnDeviceRemoved)
    );
    assert_eq!(
        scene.profile.refuse_revoking_unless_allowed(
            &scene.account_id(),
            &[&list],
            &scene.own_key()
        ),
        Err(SdkError::OwnDeviceRemoved)
    );
}
