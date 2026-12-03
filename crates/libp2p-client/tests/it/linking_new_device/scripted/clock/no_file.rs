// SPDX-License-Identifier: AGPL-3.0-only
//! scripted half (property I1): from the invitation to every exit before the
//! reply, the new device opens no file.
//!
//! The node is scripted and the existing device keeps its profile, and so its
//! file, from before the files are listed, so the files the process holds open
//! at the start of a test are the ones it holds at every step: a regular file
//! held open at a step was opened by the new device. The
//! steps from the reply to the activation run on the real wire in
//! `memory_draft::no_file`.

use std::time::Duration;

use pigeon_crypto::mothers;
use pigeon_sdk::linking::{LinkingState, Watch, WipeReason, Withdrawal};

use super::{Existing, Scene, manual_clock, scene_of};
use crate::linking_new_device::open_files::OpenFiles;

/// A scene, and the files held once its existing device exists. That device
/// keeps its profile, and so its file, for the whole test; the checks look for
/// the files that the new device opens.
async fn watched_scene() -> (OpenFiles, Scene) {
    let clock = manual_clock();
    let existing = Existing::new(clock.as_ref());
    let files = OpenFiles::now().await;
    (files, scene_of(clock, existing).await)
}

/// As [`watched_scene`], with the provisioning of its existing device accepted.
async fn watched_accepted() -> (OpenFiles, Scene) {
    let (files, scene) = watched_scene().await;
    (files, Scene::accept(scene).await)
}

/// The linking is over and holds nothing it received or made.
fn assert_over(scene: &Scene) {
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
    assert_eq!(scene.linking.carried_grant_count(), 0);
    assert!(scene.linking.accepted().is_none());
}

#[tokio::test]
async fn the_new_device_opens_no_file_from_the_invitation_to_the_reply_cut_off() {
    let (files, mut scene) = watched_scene().await;
    files
        .assert_none_opened("the invitation is published")
        .await;
    assert_eq!(scene.linking.poll().await, Ok(Watch::Waiting));
    files.assert_none_opened("an empty read of the queue").await;
    scene.provision_from(&scene.existing).await;
    assert_eq!(scene.linking.poll().await, Ok(Watch::Accepted));
    assert!(scene.linking.holds_secrets());
    files
        .assert_none_opened("the provisioning is accepted")
        .await;
    scene
        .linking
        .confirm_account_number()
        .expect("a provisioning is accepted");
    files
        .assert_none_opened("the account number is confirmed")
        .await;

    scene.monotonic.advance(Duration::from_secs(601));
    assert_eq!(
        scene.linking.expire_if_due().await,
        Some(WipeReason::ReplyTooLate)
    );

    assert_over(&scene);
    files
        .assert_none_opened("wiped: the reply would be too late")
        .await;
}

#[tokio::test]
async fn a_cancel_while_inviting_leaves_no_file() {
    let (files, mut scene) = watched_scene().await;
    scene.linking.cancel_handle().cancel();

    assert_eq!(
        scene.linking.poll().await,
        Ok(Watch::Cancelled(Withdrawal::Confirmed))
    );

    assert_over(&scene);
    files.assert_none_opened("cancelled while inviting").await;
}

#[tokio::test]
async fn two_accounts_answering_leave_no_file() {
    let clock = manual_clock();
    let existing = Existing::new(clock.as_ref());
    let other = Existing::with_seed(mothers::provisioning_b(), clock.as_ref());
    let files = OpenFiles::now().await;
    let mut scene = scene_of(clock, existing).await;
    scene.provision_from(&scene.existing).await;
    scene.provision_from(&other).await;

    assert_eq!(scene.linking.poll().await, Ok(Watch::AnotherDeviceAnswered));

    assert_over(&scene);
    files.assert_none_opened("two accounts answered").await;
}

#[tokio::test]
async fn a_cancel_after_the_acceptance_leaves_no_file() {
    let (files, mut scene) = watched_accepted().await;
    files
        .assert_none_opened("the provisioning is accepted")
        .await;

    scene.linking.cancel().await;

    assert_over(&scene);
    files
        .assert_none_opened("cancelled after the acceptance")
        .await;
}

#[tokio::test]
async fn the_hard_cap_leaves_no_file() {
    let (files, mut scene) = watched_accepted().await;
    scene.monotonic.advance(Duration::from_mins(12));

    assert_eq!(
        scene.linking.expire_if_due().await,
        Some(WipeReason::Deadline)
    );

    assert_over(&scene);
    files.assert_none_opened("wiped at the hard cap").await;
}

#[tokio::test]
async fn a_linking_dropped_while_it_holds_the_secrets_leaves_no_file() {
    let (files, scene) = watched_accepted().await;
    assert!(scene.linking.holds_secrets());

    drop(scene);

    files.assert_none_opened("dropped while accepted").await;
}
