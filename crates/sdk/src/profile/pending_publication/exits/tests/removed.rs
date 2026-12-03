// SPDX-License-Identifier: AGPL-3.0-only
//! The two signatures of a re-sign and a move refuse for a removed device by
//! themselves, with no refusal of the flow before them (ADR 0028 section
//! 2.5.5, holder H3). The same call before the removal signs.

use pigeon_crypto::{
    error::DirectoryError,
    identity_records::{AccountKeys, device_list::VerifiedDeviceList},
    mothers,
    prekey_batch::VerifiedPrekeyBatch,
};

use super::super::{
    replacement::{fresh_batch, held_prekeys},
    resign_bundle,
};
use crate::{
    error::SdkError,
    profile::{
        ProfileError,
        devices::own_observation::tests::Scene,
        pending_publication::{
            PublicationState,
            new_batch::{BatchFor, directory_error},
            tests::publication,
        },
    },
};

/// A scene whose profile kept a publication and is listed: nothing is removed.
fn kept() -> Scene {
    let scene = Scene::new();
    let (pending, private) = publication(&scene.profile);
    scene
        .profile
        .keep_publication::<ProfileError>(&pending, &private)
        .unwrap();
    scene
}

/// The device of the scene as its first list names it.
fn listed_device(scene: &Scene) -> VerifiedDeviceList {
    VerifiedDeviceList::verify(&scene.list(1, &scene.first_devices()), &scene.keys(), None).unwrap()
}

#[test]
fn resign_bundle_signs_nothing_for_a_removed_device() {
    let scene = kept();
    let PublicationState::Interrupted(pending) = scene.profile.publication_state().unwrap() else {
        panic!("the publication is kept");
    };
    let (keys, own) = (scene.keys(), scene.profile.stored_account().unwrap());
    let device = listed_device(&scene).active_device(scene.own_id()).unwrap();
    let resign = || resign_bundle(&scene.profile, (&keys, &own), &device, &pending.bundle, 2);
    assert_eq!(resign().unwrap().version, 2, "a listed device signs");

    scene.remove_this_device();

    assert!(matches!(resign(), Err(SdkError::OwnDeviceRemoved)));
}

#[test]
fn new_batch_signs_nothing_for_a_removed_device() {
    let scene = kept();
    let keys = scene.keys();
    let batch_for = BatchFor {
        node_peer_id: b"another node",
        count: 1,
        sequence: 2,
    };
    let sign = || {
        fresh_batch(
            &scene.profile,
            &keys,
            &batch_for,
            held_prekeys(&scene.profile).unwrap(),
        )
    };
    let device = listed_device(&scene).active_device(scene.own_id()).unwrap();
    let (batch, _held) = sign().unwrap();
    assert_eq!(
        VerifiedPrekeyBatch::verify_signature(&batch, b"another node", &device).err(),
        None::<DirectoryError>,
        "the batch of a listed device is for the account and device of the profile"
    );

    scene.remove_this_device();

    assert_eq!(sign().err(), Some(SdkError::OwnDeviceRemoved));
}

/// How many one-time key ids this profile has claimed.
fn claimed_ids(scene: &Scene) -> usize {
    scene.profile.used_prekey_ids().unwrap().len()
}

/// The keys of the exit name the account of the profile: another account's keys
/// get the typed error before an id is drawn, and the own keys, the control,
/// claim ids.
#[test]
fn new_batch_signs_nothing_for_the_keys_of_another_account() {
    let scene = kept();
    let batch_for = BatchFor {
        node_peer_id: b"another node",
        count: 1,
        sequence: 2,
    };
    let sign = |keys: &AccountKeys| {
        fresh_batch(
            &scene.profile,
            keys,
            &batch_for,
            held_prekeys(&scene.profile).unwrap(),
        )
    };
    let before = claimed_ids(&scene);

    let refused = sign(&mothers::account_keys_b().unwrap());

    assert_eq!(
        refused.err(),
        Some(directory_error(DirectoryError::WrongAccount))
    );
    assert_eq!(claimed_ids(&scene), before, "no one-time key id is claimed");
    sign(&scene.keys()).unwrap();
    assert!(
        claimed_ids(&scene) > before,
        "control: the own keys claim ids"
    );
}
