// SPDX-License-Identifier: AGPL-3.0-only
//! What a standby or removed device may do (ADR 0011 section 2.6, merge list, point 4; ADR
//! 0027 sections 2.3 and 2.4): a standby device links nothing and
//! revokes no other device, and may revoke its own key; a removed device
//! signs nothing.

use pigeon_crypto::{
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::{DeviceSet, DeviceStatus, VerifiedDeviceList},
};

use super::{OwnKeyStanding, refuse_signing};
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

/// The standing of a key is its status in the set: a key the set does not list
/// is unlisted, a revoked one is removed. Kills: a status mapped to another
/// standing in `OwnKeyStanding::of`.
#[test]
fn the_standing_of_a_key_follows_its_status_in_the_set() {
    let id = DeviceId::new(1).unwrap();

    assert_eq!(OwnKeyStanding::of(None), OwnKeyStanding::Unlisted);
    assert_eq!(
        OwnKeyStanding::of(Some(DeviceStatus::Active(id))),
        OwnKeyStanding::Active
    );
    assert_eq!(
        OwnKeyStanding::of(Some(DeviceStatus::Standby(id))),
        OwnKeyStanding::Standby
    );
    assert_eq!(
        OwnKeyStanding::of(Some(DeviceStatus::Revoked(id))),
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
        Err(SdkError::OwnKeyStandby)
    );
    for revoking_own_key in [true, false] {
        assert_eq!(
            refuse_signing(OwnKeyStanding::Removed, revoking_own_key),
            Err(SdkError::OwnDeviceRemoved)
        );
        for signs in [OwnKeyStanding::Active, OwnKeyStanding::Unlisted] {
            assert_eq!(refuse_signing(signs, revoking_own_key), Ok(()));
        }
    }
}
