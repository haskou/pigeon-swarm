// SPDX-License-Identifier: AGPL-3.0-only
//! The PS-797 rotation mark (ADR 0027 section 2.8): written in the
//! transaction of every commit that newly revokes another key, through both
//! triggers, once per commit, and never for the own key. The rotation itself
//! is card PS-808; this card writes only the mark.

use crate::linking::OfferedListing;
use pigeon_crypto::{
    error::RecordError,
    identity_records::device_list::{
        DeviceSet, VerifiedDeviceList, observation::notice::OwnDeviceNoticeKind,
    },
};
use pigeon_store::rotation_mark;

use super::{Scene, device, new_key};
use crate::error::SdkError;

const MARK_RECORD: &str = "own.rotation_mark.v1";

fn mark(scene: &Scene) -> Option<Vec<Vec<u8>>> {
    rotation_mark::load(&scene.profile.database)
        .unwrap()
        .map(|held| held.keys().map(|key| key.serialize().to_vec()).collect())
}

#[test]
fn a_revocation_learned_by_the_observation_step_starts_the_rotation_in_the_same_transaction() {
    let scene = Scene::new();
    scene.baseline();
    let other = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), other).unwrap();
    scene.receive(&scene.list(2, &devices)).unwrap();
    assert_eq!(mark(&scene), None, "an addition starts no rotation");
    devices.revoke(&other).unwrap();

    scene.receive(&scene.list(3, &devices)).unwrap();

    assert_eq!(mark(&scene), Some(vec![other.serialize().to_vec()]));
    assert!(scene.kinds().contains(&OwnDeviceNoticeKind::SiblingRemoved));
}

#[test]
fn the_observed_set_and_the_mark_are_stored_together_or_not_at_all() {
    let scene = Scene::new();
    scene.baseline();
    let other = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), other).unwrap();
    scene.receive(&scene.list(2, &devices)).unwrap();
    let observed_before = scene
        .profile
        .observed_device_set(&scene.account_id())
        .unwrap();
    let pending_before = scene.pending();
    // A stored mark that does not decode makes the join fail inside the commit.
    scene
        .profile
        .database
        .put(MARK_RECORD, b"not a mark")
        .unwrap();
    devices.revoke(&other).unwrap();

    let result = scene.receive(&scene.list(3, &devices));

    assert_eq!(
        result,
        Err(SdkError::OwnRecordInvalid(RecordError::InvalidJoinState))
    );
    assert_eq!(
        scene
            .profile
            .observed_device_set(&scene.account_id())
            .unwrap(),
        observed_before,
        "the revocation was not recorded without its rotation mark"
    );
    assert_eq!(scene.pending(), pending_before);
}

/// This device offers `offered` (linking step A9) and the next list it signs
/// revokes it (the failure rule): both are kept by this device.
fn offer_then_revoke_by_the_failure_rule(
    scene: &Scene,
) -> pigeon_crypto::device_auth::DeviceAuthPublicKey {
    let offered = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), offered).unwrap();
    scene
        .profile
        .keep_offered_records(
            &scene.account_id(),
            &scene.identity_doc(),
            &scene.offering_list(2, &devices, &offered, &[]),
            &OfferedListing::for_test(offered),
        )
        .unwrap();
    devices.revoke(&offered).unwrap();
    scene
        .keep_joined(&scene.joined_list(3, &devices, &[offered]))
        .unwrap();
    offered
}

#[test]
fn a_revocation_this_device_keeps_starts_the_rotation_in_the_keep_transaction() {
    let scene = Scene::new();
    scene.baseline();

    let offered = offer_then_revoke_by_the_failure_rule(&scene);

    assert_eq!(mark(&scene), Some(vec![offered.serialize().to_vec()]));
    assert!(
        scene.pending().is_empty(),
        "the listing and the failure-rule tombstone of the offered key are this device's own change"
    );
}

#[test]
fn a_replayed_or_own_kept_revocation_starts_no_second_rotation() {
    let scene = Scene::new();
    scene.baseline();
    let offered = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), offered).unwrap();
    scene
        .profile
        .keep_offered_records(
            &scene.account_id(),
            &scene.identity_doc(),
            &scene.offering_list(2, &devices, &offered, &[]),
            &OfferedListing::for_test(offered),
        )
        .unwrap();
    devices.revoke(&offered).unwrap();
    let revoking = scene.joined_list(3, &devices, &[offered]);
    scene.keep_joined(&revoking).unwrap();
    assert!(mark(&scene).is_some());
    // The rotation card clears the mark when it ran; a later replay of the
    // list this device kept must not start another.
    scene.profile.database.delete(MARK_RECORD).unwrap();

    scene.receive(revoking.bytes()).unwrap();

    assert_eq!(
        mark(&scene),
        None,
        "the received copy of a kept list starts nothing"
    );
    assert_eq!(scene.pending(), []);
}

#[test]
fn a_revocation_of_a_key_already_marked_joins_the_one_mark_without_a_second_write() {
    let scene = Scene::new();
    scene.baseline();
    let (first, second) = (new_key(), new_key());
    let mut devices = scene.first_devices();
    devices.add(device(2), first).unwrap();
    devices.add(device(3), second).unwrap();
    scene.receive(&scene.list(2, &devices)).unwrap();
    devices.revoke(&first).unwrap();
    scene.receive(&scene.list(3, &devices)).unwrap();
    devices.revoke(&second).unwrap();

    scene.receive(&scene.list(4, &devices)).unwrap();

    let held = mark(&scene).unwrap();
    assert_eq!(held.len(), 2);
}

#[test]
fn a_revocation_of_the_own_key_draws_no_mark() {
    let scene = Scene::new();
    scene.baseline();
    let mut devices = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();
    devices.revoke(&scene.own_key()).unwrap();

    scene.receive(&scene.list(2, &devices)).unwrap();

    assert!(
        scene
            .kinds()
            .contains(&OwnDeviceNoticeKind::ThisDeviceRemoved)
    );
    assert_eq!(
        mark(&scene),
        None,
        "a removed device is not a remaining device"
    );
}

#[test]
fn a_revocation_the_activation_list_carries_starts_the_rotation_in_the_baseline_transaction() {
    let scene = Scene::new();
    let (existing, sibling) = (new_key(), new_key());
    let mut provisioned = DeviceSet::new();
    provisioned.add(device(1), existing).unwrap();
    provisioned.add(device(3), sibling).unwrap();
    let mut activated = provisioned.clone();
    activated.add(device(2), scene.own_key()).unwrap();
    activated.revoke(&sibling).unwrap();
    let verified = |version, devices: &DeviceSet| {
        VerifiedDeviceList::verify(&scene.list(version, devices), &scene.keys(), None).unwrap()
    };

    crate::profile::own_observation::write_activation_baseline(
        &scene.profile.database,
        &verified(2, &provisioned),
        &verified(3, &activated),
        &scene.own_key(),
    )
    .unwrap();

    assert_eq!(mark(&scene), Some(vec![sibling.serialize().to_vec()]));
}
