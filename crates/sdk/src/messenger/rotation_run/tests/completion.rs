// SPDX-License-Identifier: AGPL-3.0-only
//! The completion of a round (ADR 0021 section 2.6.1; rows W5 and W8): a round
//! completes when a node accepted version + 1, whoever has been told; a node that
//! cannot be reached leaves it pending; who is still to be told is stored, so a
//! restart loses nobody and signs no second version.

use super::{
    Run, due_scene, outcomes,
    scene::{NAMED_NODE, Scene, two_node_roles},
};
use crate::{
    identifiers::NetworkId as SdkNetworkId,
    messenger::{PendingStep, RoundOutcome},
};

/// The next open of the app: the rotation due at the open, then the inbox.
async fn open_again(scene: &Scene) -> Run {
    let messenger = scene.messenger();
    let network = SdkNetworkId::from_proto(scene.network.clone());
    let run = messenger
        .run_due_rotations(&network, &two_node_roles())
        .await;
    messenger
        .publish_inbox(&network, &two_node_roles())
        .await
        .unwrap();
    run
}

#[tokio::test]
async fn a_round_completes_when_the_version_is_accepted_and_its_run_tells_the_contact() {
    let scene = due_scene();

    let run = scene.run().await;

    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed]);
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
    assert_eq!(scene.told(), vec![(scene.correspondents[0].bytes(), 1)]);
    assert_eq!(scene.due_rounds(), Vec::new(), "the round is gone");
}

/// The old write key is dead at the node from then on, whoever has been told.
#[tokio::test]
async fn a_round_is_complete_when_the_node_took_the_key() {
    let scene = due_scene();
    scene.mesh.silence(NAMED_NODE);

    let run = scene.run().await;

    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed]);
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
    assert_eq!(scene.due_rounds(), Vec::new(), "the round is gone");
    assert_eq!(scene.told(), Vec::new());
    assert!(
        scene.armed().contains(&scene.correspondents[0].bytes()),
        "the contact is still to be told"
    );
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
    assert_eq!(scene.told(), Vec::new(), "no grant goes before the version");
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
async fn a_restart_between_the_registration_and_the_messages_tells_the_contact_with_no_second_version()
 {
    let mut scene = due_scene();
    scene.mesh.take_directory_down();

    let first = scene.run().await;

    assert_eq!(outcomes(&first), vec![RoundOutcome::Completed]);
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
    assert_eq!(scene.told(), Vec::new());

    scene.restart();
    scene.mesh.bring_directory_up();
    let second = open_again(&scene).await;

    assert_eq!(outcomes(&second), Vec::new(), "no round is due");
    assert_eq!(
        scene.mesh.registered_versions(),
        vec![2],
        "the stored version decides: no second registration"
    );
    assert_eq!(scene.mailbox().registration_version(), 2);
    assert_eq!(scene.told(), vec![(scene.correspondents[0].bytes(), 1)]);
}

#[tokio::test]
async fn the_round_names_the_version_it_made_and_the_name_survives_a_restart() {
    let mut scene = due_scene();
    assert_eq!(
        scene.rotated_versions(),
        vec![None],
        "no version before the run made one"
    );
    scene.mesh.take_class_u_down();

    let first = scene.run().await;

    assert_eq!(
        outcomes(&first),
        vec![RoundOutcome::Pending(PendingStep::Registration)]
    );
    assert_eq!(
        scene.rotated_versions(),
        vec![Some(2)],
        "the pending round names its version"
    );

    scene.restart();

    assert_eq!(
        scene.rotated_versions(),
        vec![Some(2)],
        "read from the stored round after the profile file was opened again"
    );
    scene.mesh.bring_class_u_up();
    let second = scene.run().await;
    assert_eq!(outcomes(&second), vec![RoundOutcome::Completed]);
    assert_eq!(
        scene.mesh.registered_versions(),
        vec![2],
        "the stored link decides: no second version"
    );
    assert_eq!(scene.due_rounds(), Vec::new(), "the round is gone");
}
