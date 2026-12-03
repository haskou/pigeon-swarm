// SPDX-License-Identifier: AGPL-3.0-only
//! A stored anchor or record that is not what this profile wrote is local
//! corruption: an own record that does not verify, never skipped (ADR 0027
//! sections 2.4 and 2.6).

use pigeon_crypto::{
    error::RecordError, identity_records::device_list::observation::transition::ObservedTransition,
};

use super::{Scene, device, new_key};
use crate::{
    error::{RecordCause, SdkError},
    identity::AccountCreation,
};

/// A scene whose stored baseline names another key as the own key: the
/// first list lists `other` as this account's first device.
fn scene_with_an_anchor_for_another_key() -> Scene {
    let scene = Scene::new();
    let other = new_key();
    let mut devices = pigeon_crypto::identity_records::device_list::DeviceSet::new();
    devices.add(device(1), other).unwrap();
    let list = scene.list(1, &devices);
    let verified = pigeon_crypto::identity_records::device_list::VerifiedDeviceList::verify(
        &list,
        &scene.keys(),
        None,
    )
    .unwrap();
    let transition = ObservedTransition::account_creation(&verified, &other).unwrap();
    scene
        .profile
        .database
        .transaction(|transaction| scene.profile.commit_transition_in(transaction, &transition))
        .unwrap();
    scene
}

#[test]
fn an_anchor_for_another_key_is_an_own_record_that_does_not_verify_on_a_received_list() {
    let scene = scene_with_an_anchor_for_another_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();

    let result = scene.receive(&scene.list(2, &devices));

    assert_eq!(
        result,
        Err(SdkError::OwnRecordInvalid(RecordCause(
            RecordError::InvalidKey
        )))
    );
    assert_eq!(scene.pending(), []);
}

#[test]
fn an_anchor_for_another_key_is_an_own_record_that_does_not_verify_at_the_keep() {
    let scene = scene_with_an_anchor_for_another_key();

    let result = scene.keep_plain(&scene.list(2, &scene.first_devices()));

    assert_eq!(
        result,
        Err(SdkError::OwnRecordInvalid(RecordCause(
            RecordError::InvalidKey
        )))
    );
}

#[test]
fn an_observed_set_that_does_not_decode_is_an_own_record_that_does_not_verify() {
    let scene = Scene::new();
    scene.baseline();
    scene
        .profile
        .database
        .put("own.observed_set.v1", b"not a set")
        .unwrap();
    let mut devices = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();

    let result = scene.receive(&scene.list(2, &devices));

    assert_eq!(
        result,
        Err(SdkError::OwnRecordInvalid(RecordCause(
            RecordError::InvalidJoinState
        )))
    );
}

#[test]
fn a_notices_record_that_does_not_decode_is_an_own_record_that_does_not_verify() {
    let scene = Scene::new();
    scene.baseline();
    scene
        .profile
        .database
        .put("own.device_list_notices.v1", b"not notices")
        .unwrap();

    assert_eq!(
        scene.profile.pending_own_device_notices(),
        Err(SdkError::OwnRecordInvalid(RecordCause(
            RecordError::InvalidJoinState
        )))
    );
}

#[test]
fn creation_with_a_first_list_that_does_not_list_this_device_is_refused() {
    let scene = Scene::new();
    let mut devices = pigeon_crypto::identity_records::device_list::DeviceSet::new();
    devices.add(device(1), new_key()).unwrap();
    let list = scene.list(1, &devices);

    let result = scene.profile.keep_created_records(
        &scene.account_id(),
        &scene.identity_doc(),
        &list,
        &AccountCreation::for_tests(),
    );

    assert_eq!(
        result,
        Err(SdkError::OwnRecordInvalid(RecordCause(
            RecordError::UnknownDevice
        )))
    );
    assert!(
        scene
            .profile
            .observation_anchor(&scene.account_id())
            .unwrap()
            .is_none()
    );
}
