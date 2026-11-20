// SPDX-License-Identifier: AGPL-3.0-only
//! The completion of a round (spec section 4.5.7, "The mark is cleared when the
//! node accepted version + 1 and the grant-only messages are queued"; rows W5
//! and W8): a round completes only when a node accepted version + 1 and the
//! grant-only messages are queued; a node that cannot be reached leaves it
//! pending; a restart between the registration and the queueing resumes without
//! signing a second version.

use super::{
    AFTER_EVERY_DEADLINE, SEED_B, outcomes,
    queue::Queue,
    scene::{Scene, two_node_roles},
};
use crate::messenger::{PendingStep, RoundOutcome, RoundReport};

/// A scene with one accepted correspondent, a revoked sibling and a due round.
fn due_scene() -> Scene {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    scene
}

#[tokio::test]
async fn a_round_completes_when_the_version_is_accepted_and_the_messages_are_queued() {
    let scene = due_scene();

    let run = scene.run().await;

    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed]);
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
    assert_eq!(run.queue.batches(), 1, "one batch for the one round");
    assert_eq!(run.queue.recipients().len(), 1);
    assert_eq!(scene.due_rounds(), Vec::new(), "the round is gone");
}

#[tokio::test]
async fn a_class_u_node_that_cannot_be_reached_leaves_the_round_pending_and_the_next_run_registers_one_version()
 {
    let scene = due_scene();
    scene.mesh.take_class_u_down();

    let first = scene.run().await;

    assert_eq!(
        outcomes(&first),
        vec![RoundOutcome::Pending(PendingStep::Registration)]
    );
    assert_eq!(scene.mesh.registered_versions(), Vec::<u64>::new());
    assert_eq!(first.queue.batches(), 0, "no grant goes before the version");
    assert_eq!(scene.due_rounds(), vec![scene.network.clone()]);

    scene.mesh.bring_class_u_up();
    let second = scene.run().await;

    assert_eq!(outcomes(&second), vec![RoundOutcome::Completed]);
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
    assert_eq!(
        scene.mailbox().registration_version(),
        2,
        "never a third version"
    );
}

#[tokio::test]
async fn a_restart_between_the_registration_and_the_queueing_resumes_without_signing_a_second_version()
 {
    let mut scene = due_scene();
    scene.mesh.take_directory_down();

    let first = scene.run().await;

    assert_eq!(
        outcomes(&first),
        vec![RoundOutcome::Pending(PendingStep::GrantMessages)]
    );
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
    assert_eq!(first.queue.batches(), 0);

    scene.restart();
    scene.mesh.bring_directory_up();
    let second = scene.run().await;

    assert_eq!(outcomes(&second), vec![RoundOutcome::Completed]);
    assert_eq!(
        scene.mesh.registered_versions(),
        vec![2],
        "the stored version decides: no second registration"
    );
    assert_eq!(scene.mailbox().registration_version(), 2);
    assert_eq!(second.queue.recipients().len(), 1);
}

#[tokio::test]
async fn a_queue_that_refuses_leaves_the_round_pending_and_the_next_run_queues_it() {
    let scene = due_scene();

    let refused = scene
        .run_with(&two_node_roles(), &Queue::refusing())
        .await
        .unwrap();

    assert_eq!(
        refused
            .rounds()
            .iter()
            .map(RoundReport::outcome)
            .collect::<Vec<_>>(),
        vec![RoundOutcome::Pending(PendingStep::GrantMessages)]
    );
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
    assert_eq!(scene.due_rounds(), vec![scene.network.clone()]);

    let second = scene.run().await;

    assert_eq!(outcomes(&second), vec![RoundOutcome::Completed]);
    assert_eq!(
        scene.mesh.registered_versions(),
        vec![2],
        "no second version"
    );
    assert_eq!(second.queue.recipients().len(), 1);
}

#[tokio::test]
async fn the_round_names_the_version_it_registered_and_the_name_survives_a_restart() {
    let mut scene = due_scene();
    assert_eq!(
        scene.rotated_versions(),
        vec![None],
        "no version before the run registered one"
    );
    scene.mesh.take_directory_down();

    let first = scene.run().await;

    assert_eq!(
        outcomes(&first),
        vec![RoundOutcome::Pending(PendingStep::GrantMessages)]
    );
    assert_eq!(
        scene.rotated_versions(),
        vec![Some(2)],
        "the pending round names the registered version"
    );

    scene.restart();

    assert_eq!(
        scene.rotated_versions(),
        vec![Some(2)],
        "read from the stored round after the profile file was opened again"
    );
    scene.mesh.bring_directory_up();
    let second = scene.run().await;
    assert_eq!(outcomes(&second), vec![RoundOutcome::Completed]);
    assert_eq!(
        scene.mesh.registered_versions(),
        vec![2],
        "the stored link decides: no second registration"
    );
    assert_eq!(scene.due_rounds(), Vec::new(), "the round is gone");
}
