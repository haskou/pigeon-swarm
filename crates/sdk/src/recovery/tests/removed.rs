// SPDX-License-Identifier: AGPL-3.0-only
//! A recovered profile whose own key a later list revokes is a removed device
//! (ADR 0027 section 2.4; review SL-PS804 M2): the publication of its bundle and
//! prekeys, which `activate`, `finish` and `resume` all end with, sends
//! nothing.

use super::TestClock;
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    profile::own_observation::tests::Scene,
    recovery::{
        RecoveryError,
        publication::{KeysRequest, ToPublish, publish_device_keys},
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
        ToPublish::Fresh,
        &KeysRequest {
            account: &account,
            keys: &keys,
            node_address: "/ip4/127.0.0.1/tcp/4001/p2p/a-scripted-node",
            one_time_prekeys: 1,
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
