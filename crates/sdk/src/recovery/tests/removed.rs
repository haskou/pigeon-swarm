// SPDX-License-Identifier: AGPL-3.0-only
//! A recovered profile whose own key a later list revokes is a removed device
//! (ADR 0027 section 2.4; review SL-PS804 M2): the publication of its bundle and
//! prekeys, which `activate`, `finish` and `resume` all end with, sends
//! nothing.

use pigeon_platform::clock::SystemClock;

use crate::{
    directory::DirectoryClient,
    error::SdkError,
    profile::own_observation::tests::Scene,
    recovery::{RecoveryError, activate::publish_device_keys},
    scripted::ScriptedNode,
};

#[tokio::test]
async fn a_removed_device_publishes_no_bundle_and_no_prekeys() {
    let scene = Scene::new();
    scene.remove_this_device();
    let account = scene.profile.stored_account().unwrap();
    let mut directory = DirectoryClient::new(ScriptedNode::answering(Vec::new()));

    let published = publish_device_keys(
        &mut directory,
        &account,
        scene.profile.device().auth_key(),
        &scene.profile,
        1,
        &SystemClock,
    )
    .await;

    assert!(matches!(
        published,
        Err(RecoveryError::Sdk(SdkError::OwnDeviceRemoved))
    ));
    assert!(
        directory.into_node().requests.is_empty(),
        "nothing was sent"
    );
}
