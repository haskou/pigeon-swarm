// SPDX-License-Identifier: AGPL-3.0-only
//! The one path to the intro queue (`routes.rs`, `intro_at`), read by its two
//! callers: the intro route of a grant-only message
//! (`deliver_grant_by_intro`, which takes no mailbox node and never `Put`s,
//! also with a grant held) and the fan-out, which asks one node after another.
//! A refusal
//! carried by the wire and a failure that is no answer are told apart by each,
//! by its own rule: the route makes the first unreachable and retries the
//! second; the fan-out leaves the device pending for the first and ends the run
//! for the second.

use crate::identifiers::DeviceId as SdkDeviceId;
use pigeon_crypto::device::DeviceId;
use pigeon_proto::mailbox_v1::ErrorCode;

use super::{SEED_B, Scene, mesh::Answer, run, scene::NAMED_NODE};
use crate::{
    error::{SdkError, TransportError},
    messenger::{Delivery, DeviceUnreachable},
};

/// The intro route of a grant-only message to device 1 of the one
/// correspondent, after a run stored the contact and with a grant of that
/// device held: its intro send is answered with `intro`. No `Put` is made,
/// though a `Put` there would be taken.
async fn by_intro_then(intro: Answer) -> Result<Delivery, SdkError> {
    let scene = Scene::new(&[(SEED_B, 1)]);
    let correspondent = &scene.correspondents[0];
    run(&scene).await;
    scene
        .mesh
        .answer_puts_into(correspondent.mailbox(1), [Answer::Stored]);
    scene.mesh.answer_intros([intro]);

    let delivery = scene
        .messenger()
        .deliver_grant_by_intro(
            &[NAMED_NODE],
            &correspondent.id(),
            DeviceId::new(1).unwrap(),
            &scene.profile.use_for_tests(scene.network.as_bytes()),
        )
        .await;

    assert_eq!(
        scene.mesh.all_put_attempts(),
        0,
        "the intro route never puts"
    );
    delivery
}

#[tokio::test]
async fn the_route_makes_a_device_unreachable_when_the_intro_send_fails_with_a_refusal_code() {
    let delivery = by_intro_then(Answer::Failed(ErrorCode::QuotaExceeded)).await;

    assert_eq!(
        delivery,
        Ok(Delivery::Unreachable(DeviceUnreachable {
            device: SdkDeviceId::from_crypto(DeviceId::new(1).unwrap())
        })),
        "a node that answered with a code refused: a later try would be refused again"
    );
}

#[tokio::test]
async fn the_route_retries_a_device_when_the_intro_send_gets_no_answer() {
    let delivery = by_intro_then(Answer::Dropped).await;

    assert_eq!(
        delivery,
        Ok(Delivery::Failed(SdkError::Transport(
            TransportError::TimedOut
        ))),
        "no node answered: nothing was refused, a later try can deliver"
    );
}

#[tokio::test]
async fn the_route_makes_a_device_unreachable_when_one_node_refuses_and_one_is_silent() {
    let scene = Scene::new(&[(SEED_B, 1)]);
    let correspondent = &scene.correspondents[0];
    run(&scene).await;
    scene
        .mesh
        .answer_intros([Answer::Refused(ErrorCode::QuotaExceeded)]);
    scene.mesh.silence("silent-node");
    let device = DeviceId::new(1).unwrap();

    let delivery = scene
        .messenger()
        .deliver_grant_by_intro(
            &["refusing-node", "silent-node"],
            &correspondent.id(),
            device,
            &scene.profile.use_for_tests(scene.network.as_bytes()),
        )
        .await;

    let unreachable = DeviceUnreachable {
        device: SdkDeviceId::from_crypto(device),
    };
    assert_eq!(delivery, Ok(Delivery::Unreachable(unreachable)));
}

#[tokio::test]
async fn the_route_is_done_when_the_intro_queue_takes_the_blob() {
    let delivery = by_intro_then(Answer::Stored).await;

    assert_eq!(delivery, Ok(Delivery::Intro));
}

#[tokio::test]
async fn the_fan_out_leaves_the_device_pending_and_goes_on_when_the_intro_send_fails_with_a_code() {
    let scene = Scene::new(&[(SEED_B, 2)]);
    let correspondent = &scene.correspondents[0];
    scene.mesh.answer_puts_into(
        correspondent.mailbox(1),
        [Answer::Refused(ErrorCode::Denied)],
    );
    scene
        .mesh
        .answer_intros([Answer::Failed(ErrorCode::QuotaExceeded)]);

    let report = run(&scene).await;

    assert_eq!(report.sent(), 1, "the second device got its message");
    assert_eq!(report.pending(), 1, "the first stays pending");
    assert_eq!(
        scene.mesh.intro_recipients(),
        [(correspondent.bytes(), 2)],
        "the second device got it in its intro queue"
    );
    assert_eq!(
        scene.mesh.all_put_attempts(),
        0,
        "a carried grant is never put"
    );
}
