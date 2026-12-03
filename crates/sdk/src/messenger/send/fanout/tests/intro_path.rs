// SPDX-License-Identifier: AGPL-3.0-only
//! The one path of a `DENIED` `Put` to the intro queue (`routes.rs`, `intro_at`),
//! read by its two callers: the route of the rotation's grant-only message
//! (`deliver_sealed_grant`) and the fan-out of a linked device. A refusal
//! carried by the wire and a failure that is no answer are told apart by each,
//! by its own rule: the route makes the first unreachable and retries the
//! second; the fan-out leaves the device pending for the first and ends the run
//! for the second.

use crate::identifiers::DeviceId as SdkDeviceId;
use pigeon_crypto::device::DeviceId;
use pigeon_proto::mailbox_v1::ErrorCode;

use super::{SEED_B, Scene, mesh::Answer, run, scene::NAMED_NODE};
use crate::{
    contact_card::CardNodes,
    error::{SdkError, TransportError},
    messenger::{Delivery, DeviceUnreachable},
};

/// The route of a grant-only message to device 1 of the one correspondent, after
/// a run stored the contact: its `Put` is answered `DENIED`, and its intro send
/// is answered with `intro`.
async fn denied_then(intro: Answer) -> Result<Delivery, SdkError> {
    let scene = Scene::new(&[(SEED_B, 1)]);
    let correspondent = &scene.correspondents[0];
    run(&scene).await;
    scene.mesh.answer_puts_into(
        correspondent.mailbox(1),
        [Answer::Refused(ErrorCode::Denied)],
    );
    scene.mesh.answer_intros([intro]);
    let addresses = [NAMED_NODE];

    scene
        .messenger()
        .deliver_sealed_grant(
            &CardNodes::of(&addresses).unwrap(),
            &correspondent.id(),
            DeviceId::new(1).unwrap(),
            &scene.network,
            b"a blob sealed for the mailbox".to_vec(),
        )
        .await
}

#[tokio::test]
async fn the_route_makes_a_device_unreachable_when_the_intro_send_fails_with_a_refusal_code() {
    let delivery = denied_then(Answer::Failed(ErrorCode::QuotaExceeded)).await;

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
    let delivery = denied_then(Answer::Dropped).await;

    assert_eq!(
        delivery,
        Ok(Delivery::Failed(SdkError::Transport(
            TransportError::TimedOut
        ))),
        "no node answered: nothing was refused, a later try can deliver"
    );
}

#[tokio::test]
async fn the_route_is_done_when_the_intro_queue_takes_the_blob() {
    let delivery = denied_then(Answer::Stored).await;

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
    assert_eq!(scene.mesh.stored_in(correspondent.mailbox(2)).len(), 1);
}
