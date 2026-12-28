// SPDX-License-Identifier: AGPL-3.0-only
//! The prekey step of a network whose use ends while the step is under way (ADR 0021 section 2.6.2,
//! "The end of the use of a network"): the request that is out is the last one, and nothing is
//! signed for that network after it.

use super::{
    Answer, BUNDLE, BundleNode, Device, PUBLIC, ROTATED, RotationError, set_before_answer,
};
use crate::{directory::DirectoryClient, error::SdkError, test_network::network};

/// The step at a node that gives `answer` to a bundle, while whose request the use of the network
/// ends: the requests that the node saw and how many one-time keys the step drew.
async fn step_that_the_end_meets(answer: Answer) -> (Vec<&'static str>, usize) {
    let device = Device::published();
    device.at(ROTATED);
    let used = device.profile.use_for_tests(PUBLIC);
    let held = || device.held().one_time_prekey_ids().len();
    let (mut rival, before) = (Some(device.rival()), held());
    let _hook = set_before_answer(move || {
        if let Some(rival) = rival.take() {
            rival.end_network(used.network(), false).unwrap();
        }
    });
    let mut directory = DirectoryClient::new(BundleNode::answering(answer));

    device
        .profile
        .keep_prekeys_for_tests(&mut directory, &network(PUBLIC))
        .await;

    (directory.into_node().requests, held() - before)
}

#[tokio::test]
async fn a_use_that_ends_at_the_answer_to_the_bundle_is_followed_by_no_batch() {
    let (requests, drawn) = step_that_the_end_meets(Answer::Confirm).await;

    assert_eq!(requests, [BUNDLE]);
    assert_eq!(drawn, 0, "no key of a new batch");
}

/// The part of the step whose connection was lost is done once more, but not in a network that is
/// over.
#[tokio::test]
async fn a_use_that_ends_while_the_connection_is_lost_is_not_followed_by_the_same_bundle() {
    let (requests, drawn) = step_that_the_end_meets(Answer::Unreadable).await;

    assert_eq!(requests, [BUNDLE]);
    assert_eq!(drawn, 0);
}

#[tokio::test]
async fn a_step_that_begins_after_the_end_rotates_nothing_and_sends_nothing() {
    let device = Device::published();
    device.at(ROTATED);
    let used = device.profile.use_for_tests(PUBLIC);
    device.profile.end_network(used.network(), false).unwrap();
    let before = device.snapshot();
    let mut directory = DirectoryClient::new(BundleNode::confirming());

    let step = device
        .profile
        .keep_static_prekeys(&mut directory, &used)
        .await;

    assert!(matches!(
        step,
        Err(RotationError::Sdk(SdkError::NetworkNotInUse))
    ));
    assert_eq!(device.snapshot(), before, "nothing was signed or written");
    assert!(directory.into_node().saw_nothing());
}
