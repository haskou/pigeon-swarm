// SPDX-License-Identifier: AGPL-3.0-only
//! Where the sibling step sits in the run (spec section 4.5.7, "The account's
//! own remaining devices", Q13; row W9 of section 3.2.1): after version + 1 was
//! accepted and after the grant-only messages of the correspondents are queued,
//! once per round, and the completion of the round does not wait for it. What
//! the step does for one sibling is out of scope here; these tests read only the
//! order of what the nodes and the queue saw, and mark the step by its first
//! request that names the own account (an own-list fetch or an intro send).

use super::{
    AFTER_EVERY_DEADLINE, SEED_B,
    mesh::{Ask, Event},
    outcomes,
    queue::Queue,
    scene::{Scene, two_node_roles},
};
use pigeon_core::payload::OwnGrantBatch;

use crate::messenger::{PendingStep, RoundOutcome, RoundReport};

/// A scene with a correspondent, a revoked sibling, an active sibling whose
/// bundle no node serves, and a round that is due.
fn due_scene() -> Scene {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    scene.list_an_active_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    scene
}

/// Whether `event` is a request of the sibling step: it names the own account.
fn is_sibling_request(scene: &Scene, event: &Event) -> bool {
    let own = *scene.account.account_id().unwrap().as_bytes();
    match event {
        Event::Asked(Ask::Doc(account) | Ask::List(account) | Ask::Bundle(account, _))
        | Event::IntroSent(account, _) => *account == own,
        Event::Registered(_) | Event::Queued => false,
    }
}

/// The index of the first request of the sibling step in the log.
fn first_sibling_request(scene: &Scene) -> Option<usize> {
    scene
        .mesh
        .events()
        .iter()
        .position(|event| is_sibling_request(scene, event))
}

#[tokio::test]
async fn the_sibling_step_starts_after_version_plus_one_was_accepted() {
    let scene = due_scene();

    scene.run().await.report.unwrap();

    let events = scene.mesh.events();
    let registered = events
        .iter()
        .position(|event| *event == Event::Registered(2));
    let sibling = first_sibling_request(&scene);
    assert!(registered.is_some(), "version 2 was accepted: {events:?}");
    assert!(sibling.is_some(), "the sibling step ran: {events:?}");
    assert!(sibling > registered, "the step came first: {events:?}");
}

#[tokio::test]
async fn the_sibling_step_starts_after_the_grant_only_messages_of_the_correspondents_are_queued() {
    let scene = due_scene();

    scene.run().await.report.unwrap();

    let events = scene.mesh.events();
    let queued = events.iter().position(|event| *event == Event::Queued);
    let sibling = first_sibling_request(&scene);
    assert!(queued.is_some(), "the messages were queued: {events:?}");
    assert!(sibling.is_some(), "the sibling step ran: {events:?}");
    assert!(sibling > queued, "the step came first: {events:?}");
}

#[tokio::test]
async fn the_sibling_step_does_not_start_while_the_registration_is_not_accepted() {
    let scene = due_scene();
    scene.mesh.take_class_u_down();

    let run = scene.run().await;

    assert_eq!(
        outcomes(&run),
        vec![RoundOutcome::Pending(PendingStep::Registration)]
    );
    assert_eq!(first_sibling_request(&scene), None);
}

#[tokio::test]
async fn the_sibling_step_does_not_start_while_the_correspondent_messages_are_not_queued() {
    let scene = due_scene();
    let queue = Queue::refusing().logging_into(scene.mesh.clone());

    let report = scene.run_with(&two_node_roles(), &queue).await.unwrap();

    assert_eq!(
        report
            .rounds()
            .iter()
            .map(RoundReport::outcome)
            .collect::<Vec<_>>(),
        vec![RoundOutcome::Pending(PendingStep::GrantMessages)]
    );
    assert_eq!(first_sibling_request(&scene), None);
}

#[tokio::test]
async fn the_round_completes_while_the_sibling_cannot_be_reached() {
    // The node serves the own list but no bundle of the sibling: the step
    // reaches no sibling.
    let scene = due_scene();

    let run = scene.run().await;

    assert!(first_sibling_request(&scene).is_some(), "the step ran");
    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed]);
    assert_eq!(scene.due_rounds(), Vec::new(), "the round is gone");
    assert_eq!(run.queue.batches(), 1);
}

#[tokio::test]
async fn the_sibling_step_sends_one_intro_blob_per_sibling_per_round() {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    let sibling = scene.list_a_reachable_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    let own = *scene.account.account_id().unwrap().as_bytes();
    let intros = |scene: &Scene| {
        scene
            .mesh
            .events()
            .into_iter()
            .filter(|event| *event == Event::IntroSent(own, sibling.id))
            .count()
    };

    let first = scene.run().await;

    assert_eq!(outcomes(&first), vec![RoundOutcome::Completed]);
    assert_eq!(intros(&scene), 1, "one blob for the one sibling");
    let again = scene.run().await;
    assert_eq!(outcomes(&again), Vec::new(), "nothing is due any more");
    assert_eq!(intros(&scene), 1, "the completed round sends no more");
}
#[tokio::test]
async fn a_reachable_sibling_opens_its_intro_blob_and_reads_the_grant_of_the_new_version() {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    let sibling = scene.list_a_reachable_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    let own = *scene.account.account_id().unwrap().as_bytes();

    let run = scene.run().await;

    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed]);
    let blob = scene.mesh.intro_blob_for(own, sibling.id);
    assert!(blob.is_some(), "an intro blob was sent to the sibling");
    let mut outcome = sibling.opens(&scene.clock, &blob.unwrap_or_default());
    assert!(outcome.is_control(), "the blob carries no text");
    let batch = outcome.take_own_grant_batch();
    assert!(
        batch.is_some(),
        "the blob carries an own-device grant batch"
    );
    let entries = batch.map(OwnGrantBatch::into_entries).unwrap_or_default();
    assert_eq!(
        entries.len(),
        1,
        "one grant: the one of the rotated mailbox"
    );
    for entry in &entries {
        assert_eq!(entry.account_id(), &own, "from the own account");
        assert_eq!(
            entry.device_key_hash(),
            &scene
                .profile
                .device()
                .auth_key()
                .public_key()
                .unwrap()
                .device_address_hash(),
            "from this device"
        );
        assert_eq!(entry.grant().network_id(), &scene.network);
        assert_eq!(entry.grant().registration_version(), 2);
        assert!(
            entry
                .grant()
                .check_registration(&scene.accepted_registration())
                .is_ok(),
            "mailbox, version and write key are those the node accepted"
        );
    }
}
