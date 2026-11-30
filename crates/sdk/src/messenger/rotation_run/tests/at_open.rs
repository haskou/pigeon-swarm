// SPDX-License-Identifier: AGPL-3.0-only
//! The order at the open (spec section 4.5.7, "When the rotation runs"): the rotation due at the
//! open ends before the work that opens the inbox starts, because a round makes the new write key
//! of the mailbox first and the inbox registers the mailbox as it reads it then. From one tick on
//! the rotation runs beside the work and stops with it.

use std::time::Duration;

use pigeon_crypto::clock::Timer;
use pigeon_platform::timer::TokioTimer;

use super::{
    AFTER_EVERY_DEADLINE, SEED_B,
    driver::{DEADLINE, TEST_TICK, registered},
    queue::Queue,
    scene::{Scene, two_node_roles},
};

/// A scene with one accepted correspondent and a round that is due.
fn due_scene() -> Scene {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    scene
}

#[tokio::test]
async fn the_rotation_due_at_the_open_ends_before_the_work_starts() {
    let scene = due_scene();
    let queue = Queue::default().logging_into(scene.mesh.clone());

    let seen_by_the_work = scene
        .messenger()
        .run_with_rotation(
            &scene.network,
            &two_node_roles(),
            &queue,
            Duration::from_hours(1),
            async { (scene.mesh.registered_versions(), scene.due_rounds()) },
        )
        .await;

    assert_eq!(
        seen_by_the_work,
        (vec![2], Vec::new()),
        "the work saw the registered version and no round left"
    );
    assert_eq!(scene.mailbox().registration_version(), 2);
}

#[tokio::test(start_paused = true)]
async fn the_rotation_runs_every_tick_beside_the_work_and_stops_when_it_ends() {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    let queue = Queue::default().logging_into(scene.mesh.clone());

    let reached = scene
        .messenger()
        .run_with_rotation(
            &scene.network,
            &two_node_roles(),
            &queue,
            TEST_TICK,
            async {
                scene.advance(AFTER_EVERY_DEADLINE);
                registered(&scene, 1).await
            },
        )
        .await;

    assert!(reached, "no registration came within {DEADLINE:?}");
    assert_eq!(scene.mesh.registered_versions(), vec![2]);

    // The work has ended and so has the rotation: a round that falls due now
    // meets no driver.
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    TokioTimer.sleep(TEST_TICK * 10).await;
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
}

#[tokio::test]
async fn a_failed_run_at_the_open_does_not_stop_the_work() {
    let mut scene = due_scene();
    scene.remove_this_device();
    let queue = Queue::default().logging_into(scene.mesh.clone());

    let returned = scene
        .messenger()
        .run_with_rotation(
            &scene.network,
            &two_node_roles(),
            &queue,
            Duration::from_hours(1),
            async { "what the work returned" },
        )
        .await;

    assert_eq!(returned, "what the work returned");
    assert_eq!(scene.mesh.registered_versions(), Vec::<u64>::new());
}
