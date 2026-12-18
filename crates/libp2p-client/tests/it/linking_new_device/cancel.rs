// SPDX-License-Identifier: AGPL-3.0-only
//! A cancel before the reply, during R3 or while the keys are registered.

use super::*;

#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_before_the_reply_makes_no_key_and_puts_nothing() {
    let mut scene = Scene::confirmed().await;
    scene.linking.cancel_handle().cancel();
    assert_eq!(
        scene.reply().await,
        Ok(ReplyOutcome::Wiped(WipeReason::Cancelled))
    );
    scene.wiped.assert_nothing_was_made();
    assert_eq!(scene.world.reply_mailbox().await.len(), 0);
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_during_r3_makes_no_key_and_puts_nothing() {
    let mut scene = Scene::confirmed().await;
    let handle = scene.linking.cancel_handle();
    let recording = Recording::new().on_directory(move || handle.cancel());
    let nodes = scene.world.nodes();
    let outcome = scene
        .linking
        .send_reply(&recording, &scene.drafter, &nodes)
        .await;
    assert_eq!(outcome, Ok(ReplyOutcome::Wiped(WipeReason::Cancelled)));
    scene.wiped.assert_nothing_was_made();
    assert_eq!(recording.own_connections(), 0);
    assert_eq!(scene.world.reply_mailbox().await.len(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_during_a_fetch_of_the_wait_ends_the_rotation_and_wipes() {
    let mut scene = Scene::replied().await;
    let handle = scene.linking.cancel_handle();
    let recording = Recording::new().on_directory(move || handle.cancel());

    let end = ended(scene.linking.wait_step(&recording).await.unwrap());

    assert_eq!(wiped_for(&end), WipeReason::Cancelled);
    assert_eq!(
        recording.directory_dials().len(),
        1,
        "the cancel ends the rotation: the second node is not asked"
    );
    scene.assert_wiped();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_while_the_keys_are_registered_wipes_them_and_puts_nothing() {
    let mut scene = Scene::confirmed().await;
    let handle = scene.linking.cancel_handle();
    let recording = Recording::new().on_own(move || handle.cancel());
    let nodes = scene.world.nodes();
    let outcome = scene
        .linking
        .send_reply(&recording, &scene.drafter, &nodes)
        .await;
    assert_eq!(outcome, Ok(ReplyOutcome::Wiped(WipeReason::Cancelled)));
    assert_eq!(
        scene.world.reply_mailbox().await.len(),
        0,
        "the check right before the put"
    );
    scene.assert_wiped();
}
