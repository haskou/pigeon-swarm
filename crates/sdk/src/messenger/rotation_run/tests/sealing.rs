// SPDX-License-Identifier: AGPL-3.0-only
//! What the class N node answers while a contact is told after a round (ADR 0021 section 2.15; rows
//! W8 and W10 of spec section 3.2.1), told apart: a refusal is an answer, silence is not. With no
//! list learned nobody of the contact is told; a refused bundle or message passes over that device
//! alone. The message goes into the intro queue and never by a `Put`, also with a grant held. None
//! of it holds the round.

use pigeon_proto::mailbox_v1::ErrorCode;

use super::{AFTER_EVERY_DEADLINE, SEED_B, outcomes, scene::Scene};
use crate::{
    error::{IntroSendError, TransportError},
    messenger::RoundOutcome,
    test_support::mesh::{Fetch, FetchAnswer},
};

/// A due round and one contact of `device_count` devices whose grant is held.
fn due_with_a_contact_of(device_count: u8) -> Scene {
    let mut scene = Scene::new(b"public", &[(SEED_B, device_count)]);
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    scene
}

/// The one contact of `scene`.
fn contact(scene: &Scene) -> [u8; 32] {
    scene.correspondents[0].bytes()
}

/// One run of a new messenger, whose round completes; the devices told so far.
async fn told_after_a_run(scene: &Scene) -> Vec<u8> {
    let due = scene.due_rounds().len();
    let run = scene.run().await;
    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed; due]);
    assert_eq!(scene.mesh.all_put_attempts(), 0, "no put at any node");
    let told = scene.told();
    assert!(told.iter().all(|(account, _)| *account == contact(scene)));
    told.into_iter().map(|(_, device)| device).collect()
}

/// The contact of `scene` is still to be told, and the next open tells the devices `now`.
async fn next_open_tells(scene: &Scene, now: &[u8]) {
    assert!(scene.armed().contains(&contact(scene)));
    assert_eq!(told_after_a_run(scene).await, now);
    assert!(!scene.armed().contains(&contact(scene)));
}

#[tokio::test]
async fn a_list_no_node_gives_leaves_the_contact_to_be_told() {
    for answer in [FetchAnswer::Silence, FetchAnswer::NotFound] {
        let scene = due_with_a_contact_of(1);
        scene
            .mesh
            .answer_fetch(contact(&scene), Fetch::DeviceList, answer);

        assert_eq!(told_after_a_run(&scene).await, [], "not by the held list");

        next_open_tells(&scene, &[1]).await;
    }
}

#[tokio::test]
async fn a_bundle_no_node_answers_for_leaves_the_contact_to_be_told() {
    let scene = due_with_a_contact_of(1);
    let silence = FetchAnswer::Silence;
    scene
        .mesh
        .answer_fetch(contact(&scene), Fetch::Bundle(1), silence);

    assert_eq!(told_after_a_run(&scene).await, []);

    next_open_tells(&scene, &[1]).await;
}

#[tokio::test]
async fn a_bundle_the_node_refuses_passes_over_that_device_and_the_others_get_their_message() {
    let scene = due_with_a_contact_of(2);
    let refused = FetchAnswer::NotFound;
    scene
        .mesh
        .answer_fetch(contact(&scene), Fetch::Bundle(2), refused);

    assert_eq!(told_after_a_run(&scene).await, [1]);

    next_open_tells(&scene, &[1, 2]).await;
}

#[tokio::test]
async fn a_message_the_node_refuses_passes_over_that_device_and_the_others_get_theirs() {
    let scene = due_with_a_contact_of(2);
    scene
        .mesh
        .answer_intros([Err(IntroSendError::TicketRefused)]);

    assert_eq!(told_after_a_run(&scene).await, [2]);

    next_open_tells(&scene, &[1, 2]).await;
}

#[tokio::test]
async fn a_message_the_node_does_not_answer_is_sent_again_with_no_further_version() {
    let scene = due_with_a_contact_of(1);
    let timed_out = IntroSendError::Transport(TransportError::TimedOut);
    scene.mesh.answer_intros([Err(timed_out)]);

    assert_eq!(told_after_a_run(&scene).await, []);

    next_open_tells(&scene, &[1]).await;
    assert_eq!(scene.mesh.registrations_sent(), vec![2], "one version");
}

/// The held grant names a mailbox, and a `Put` there would show the node its id.
#[tokio::test]
async fn a_put_that_a_node_would_answer_is_never_asked_for() {
    let scene = due_with_a_contact_of(1);
    let denied = Err(TransportError::Rejected(ErrorCode::Denied));
    scene.mesh.answer_puts([denied]);

    assert_eq!(told_after_a_run(&scene).await, [1]);
}
