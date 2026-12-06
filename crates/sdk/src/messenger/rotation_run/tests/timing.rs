// SPDX-License-Identifier: AGPL-3.0-only
//! When the rotation runs (spec section 4.5.7, "When the rotation runs"; row
//! W3): at the open and while the profile stays unlocked, once the deadline has
//! passed, and never before it.

use super::{
    AFTER_EVERY_DEADLINE, BEFORE_EVERY_DEADLINE, SEED_B, outcomes,
    scene::{OWN_NODE, Scene},
};
use crate::messenger::RoundOutcome;

#[tokio::test]
async fn a_round_before_its_deadline_is_not_rotated() {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    scene.advance(BEFORE_EVERY_DEADLINE);

    let run = scene.run().await;

    assert_eq!(outcomes(&run), Vec::new(), "no round is due");
    assert_eq!(scene.mesh.registered_versions(), Vec::<u64>::new());
    assert_eq!(
        scene.mesh.connections(),
        0,
        "no node was asked for anything"
    );
    assert_eq!(scene.mailbox().registration_version(), 1);
    assert_eq!(run.queue.batches(), 0);
}

#[tokio::test]
async fn a_round_whose_deadline_passed_while_the_app_was_closed_is_rotated_at_the_next_open() {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    scene.restart();

    let run = scene.run().await;

    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed]);
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
    assert_eq!(scene.mesh.registrations()[0].0, OWN_NODE);
}

#[tokio::test]
async fn a_round_whose_deadline_passes_while_the_app_stays_open_is_rotated_by_the_next_run() {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    let before = scene.run().await;
    assert_eq!(outcomes(&before), Vec::new(), "not due yet");
    assert_eq!(scene.mesh.registered_versions(), Vec::<u64>::new());

    scene.advance(AFTER_EVERY_DEADLINE);
    let after = scene.run().await;

    assert_eq!(outcomes(&after), vec![RoundOutcome::Completed]);
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
}
