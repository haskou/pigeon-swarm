// SPDX-License-Identifier: AGPL-3.0-only
//! A removed device makes no first publication: nothing is signed, so no
//! private key is kept and no record is written (ADR 0027 section 2.4).

use super::{DeviceIdentity, TestClock};
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    profile::{own_observation::tests::Scene, pending_publication::PublicationState},
    scripted::ScriptedNode,
    test_seed::publish_request,
};

#[tokio::test]
async fn first_publication_signs_nothing_for_a_removed_device() {
    let Scene { profile, .. } = {
        let scene = Scene::new();
        scene.remove_this_device();
        scene
    };
    let account = profile.stored_account().unwrap();
    let mut identity = DeviceIdentity::from_parts(account, profile).unwrap();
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
}
