// SPDX-License-Identifier: AGPL-3.0-only
//! A recovered profile whose own key a later list revokes is a removed device
//! (ADR 0027 section 2.4): the publication of its bundle and
//! prekeys, which `activate`, `finish` and `resume` all end with, sends
//! nothing.

use super::TestClock;
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    profile::own_observation::tests::Scene,
    recovery::{
        RecoveryError,
        publication::{KeysRequest, ToPublish, publish_device_keys, sign_publication},
    },
    scripted::ScriptedNode,
};

#[tokio::test]
async fn a_removed_device_publishes_no_bundle_and_no_prekeys() {
    let scene = Scene::new();
    scene.remove_this_device();
    let account = scene.profile.stored_account().unwrap();
    let keys = scene.keys();
    let mut directory = DirectoryClient::new(ScriptedNode::answering(Vec::new()));

    let published = publish_device_keys(
        &mut directory,
        &scene.profile,
        ToPublish::fresh(&scene.profile, 1).unwrap(),
        &KeysRequest {
            account: &account,
            keys: &keys,
            node_address: "/ip4/127.0.0.1/tcp/4001/p2p/a-scripted-node",
            clock: &TestClock,
        },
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

/// The signing step itself refuses, with no refusal of the publication before
/// it, and makes no private key. The same call before the removal signs.
#[test]
fn recovery_publication_signs_nothing_for_a_removed_device() {
    let scene = Scene::new();
    let account = scene.profile.stored_account().unwrap();
    let keys = scene.keys();
    let directory = DirectoryClient::new(ScriptedNode::answering(Vec::new()));
    let sign = || {
        sign_publication(
            &directory,
            &scene.profile,
            &super::request(&account, &keys),
            scene.profile.check_room_for_publication(1).unwrap(),
        )
    };
    assert!(sign().is_ok(), "a listed device signs");

    scene.remove_this_device();

    assert!(matches!(
        sign().err(),
        Some(RecoveryError::Sdk(SdkError::OwnDeviceRemoved))
    ));
}
