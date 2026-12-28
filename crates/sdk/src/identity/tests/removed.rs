// SPDX-License-Identifier: AGPL-3.0-only
//! A removed device makes no first publication: no prekey id is claimed, nothing is
//! signed, so no private key is kept and no record is written (ADR 0027 section 2.4).

use pigeon_crypto::creation::CreationWitness;

use super::{DeviceIdentity, TestClock};
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    profile::{own_observation::tests::Scene, pending_publication::PublicationState},
    scripted::ScriptedNode,
    test_support::seed::publish_request,
};

#[tokio::test]
async fn first_publication_draws_and_signs_nothing_for_a_removed_device() {
    let Scene { profile, .. } = {
        let scene = Scene::new();
        scene.remove_this_device();
        scene
    };
    let account = profile.stored_account().unwrap();
    // A device that still holds the creation witness, so that the removal is the only reason
    // to refuse: the profile is the one gate, and it refuses before an id is claimed.
    let witness = CreationWitness::for_tests(&account.identity().unwrap().public_key().unwrap());
    let mut identity = DeviceIdentity::from_parts(account, profile).unwrap();
    identity.creation = Some(witness);
    let mut directory = DirectoryClient::new(ScriptedNode::answering(Vec::new()));

    let refused = identity
        .publish_through(&mut directory, &publish_request(1), &TestClock)
        .await;

    assert_eq!(refused.err(), Some(SdkError::OwnDeviceRemoved));
    assert!(
        directory.into_node().requests.is_empty(),
        "nothing was sent"
    );
    assert!(matches!(
        identity.profile.publication_state().unwrap(),
        PublicationState::Fresh
    ));
    assert!(identity.creation.is_some(), "the witness was not taken");
    assert_eq!(
        identity.profile.used_prekey_ids().unwrap().len(),
        0,
        "no prekey id was claimed"
    );
}
