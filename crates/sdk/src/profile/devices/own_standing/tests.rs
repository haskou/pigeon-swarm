// SPDX-License-Identifier: AGPL-3.0-only
//! What a standby or removed device may do (ADR 0011 section 2.6, merge list, point 4; ADR
//! 0027 sections 2.3 and 2.4): a standby device links nothing and
//! revokes no other device, and may revoke its own key; a removed device
//! signs nothing.

use pigeon_core::own_list::standing::{OwnKeyStanding, SigningRefusal};
use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::{DeviceSet, VerifiedDeviceList},
};

use crate::{
    error::SdkError,
    profile::devices::own_observation::tests::{Scene, key_larger_than, new_key},
};

fn verified(scene: &Scene, version: u64, devices: &DeviceSet) -> VerifiedDeviceList {
    VerifiedDeviceList::verify(&scene.list(version, devices), &scene.keys(), None).unwrap()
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

/// D13: when every larger key of the id is revoked, the own key holds its id
/// again. Kills: a revoked larger key that still keeps the own key on standby.
#[test]
fn the_own_key_is_active_again_once_the_larger_key_is_revoked() {
    let (scene, _, usurper) = standby();
    let mut devices = DeviceSet::new();
    devices.add(scene.own_id(), usurper).unwrap();
    devices.revoke(&usurper).unwrap();
    let list = verified(&scene, 3, &devices);

    let standing = scene
        .profile
        .own_key_standing(&scene.account_id(), &[&list]);

    assert_eq!(standing, Ok(OwnKeyStanding::Active));
}

/// D16 is the one check of the removed state: a key the observed set holds as
/// revoked is removed whatever the lists the caller passes say. Kills: a
/// standing read from the lists alone.
#[test]
fn a_key_the_observed_set_holds_revoked_is_removed_whatever_the_lists_say() {
    let scene = Scene::new();
    scene.remove_this_device();
    let first = verified(&scene, 1, &scene.first_devices());

    assert_eq!(
        scene.profile.own_key_standing(&scene.account_id(), &[]),
        Ok(OwnKeyStanding::Removed)
    );
    assert_eq!(
        scene
            .profile
            .own_key_standing(&scene.account_id(), &[&first]),
        Ok(OwnKeyStanding::Removed)
    );
}

/// A list that revokes the own key and that the observation has not seen reads
/// as removed too: the refusing side. Kills: a join that reads that key as
/// listed.
#[test]
fn a_list_that_revokes_the_own_key_before_the_observation_sees_it_reads_as_removed() {
    let scene = Scene::new();
    scene.baseline();
    let mut devices = scene.first_devices();
    devices.revoke(&scene.own_key()).unwrap();
    let list = verified(&scene, 2, &devices);

    assert_eq!(
        scene
            .profile
            .own_key_standing(&scene.account_id(), &[&list]),
        Ok(OwnKeyStanding::Removed)
    );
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

/// The typed refusal of the core rule reaches the front ends as the same error
/// with the same text. Kills: the two refusals swapped, a refusal mapped to
/// another error.
#[test]
fn each_core_refusal_maps_to_its_sdk_error_with_the_same_text() {
    let standby = SdkError::from(SigningRefusal::OwnKeyStandby);
    let removed = SdkError::from(SigningRefusal::OwnDeviceRemoved);

    assert_eq!(standby, SdkError::OwnKeyStandby);
    assert_eq!(removed, SdkError::OwnDeviceRemoved);
    assert_eq!(
        standby.to_string(),
        SigningRefusal::OwnKeyStandby.to_string()
    );
    assert_eq!(
        removed.to_string(),
        SigningRefusal::OwnDeviceRemoved.to_string()
    );
}
