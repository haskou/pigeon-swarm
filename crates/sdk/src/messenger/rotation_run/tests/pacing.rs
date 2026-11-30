// SPDX-License-Identifier: AGPL-3.0-only
//! The pace of a round that is pending (spec section 3.2.1, rows W6 to W8;
//! section 4.5.7; ADR 0021 sections 2.3 and 4):
//! a `Register` that got `QUOTA_EXCEEDED` or no answer is sent again after 60 s,
//! the wait doubling, and shown as a status; any other pending round waits for
//! the next open. Neither is tried again on every tick of the driver. One
//! messenger is one open: every test below runs its ticks on one messenger and
//! the "next open" on a new one. The clock is the manual wall clock of the
//! scene, moved by hand.

use std::time::Duration;

use pigeon_crypto::clock::{Timer, timeout};
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::mailbox_v1::ErrorCode;

use super::{
    AFTER_EVERY_DEADLINE, SEED_B,
    driver::{DEADLINE, TEST_TICK, driven, registered},
    mesh::Mesh,
    outcomes,
    queue::{Queue, Run},
    scene::{Scene, two_node_roles},
};
use crate::{
    error::TransportError,
    messenger::{Messenger, PendingStep, RoundOutcome},
    registration::RotationRetryCause,
};

/// The tick of the run while the profile is unlocked (`ROTATION_TICK`).
const TICK: Duration = Duration::from_secs(10);

/// A scene with one accepted correspondent and a round that is due.
fn due_scene() -> Scene {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    scene
}

fn quota_exceeded() -> TransportError {
    TransportError::Rejected(ErrorCode::QuotaExceeded)
}

/// One run of the open `messenger` into a queue that takes everything.
async fn run_on(scene: &Scene, messenger: &Messenger<'_, Mesh>) -> Run {
    let queue = Queue::default().logging_into(scene.mesh.clone());
    run_into(scene, messenger, queue).await
}

/// One run of the open `messenger` into `queue`.
async fn run_into(scene: &Scene, messenger: &Messenger<'_, Mesh>, queue: Queue) -> Run {
    let report = messenger
        .run_due_rotations(&scene.network, &two_node_roles(), &queue)
        .await;
    Run { report, queue }
}

const REGISTRATION_PENDING: RoundOutcome = RoundOutcome::Pending(PendingStep::Registration);
const MESSAGES_PENDING: RoundOutcome = RoundOutcome::Pending(PendingStep::GrantMessages);

/// The `Register` of version 2 gets `failure` first and is accepted at the
/// second try, which comes after 60 s and not on any tick before.
async fn retried_after_60_seconds(failure: TransportError, cause: RotationRetryCause) {
    let scene = due_scene();
    scene.mesh.answer_registrations(vec![Err(failure)]);
    let messenger = scene.messenger();

    let first = run_on(&scene, &messenger).await;

    assert_eq!(outcomes(&first), vec![REGISTRATION_PENDING]);
    assert_eq!(
        messenger
            .rotation_status()
            .iter()
            .map(|rotation| (rotation.network().clone(), rotation.cause()))
            .collect::<Vec<_>>(),
        vec![(scene.network.clone(), cause)],
        "the status appears after the first refusal"
    );
    for _tick in 1..=5 {
        scene.advance(TICK);
        let waiting = run_on(&scene, &messenger).await;
        assert_eq!(outcomes(&waiting), vec![REGISTRATION_PENDING]);
    }
    assert_eq!(
        scene.mesh.register_attempts().len(),
        1,
        "no send before 60 s"
    );
    assert_eq!(
        scene.mesh.own_connections().len(),
        1,
        "no connection is opened while the wait runs"
    );
    assert_eq!(scene.mailbox().registration_version(), 2, "no further key");

    scene.advance(TICK);
    let second = run_on(&scene, &messenger).await;

    assert_eq!(outcomes(&second), vec![RoundOutcome::Completed]);
    let attempts = scene.mesh.register_attempts();
    assert_eq!(attempts.len(), 2, "one send after 60 s");
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
    assert!(
        messenger.rotation_status().is_empty(),
        "the status clears when the node accepts"
    );
    assert_eq!(scene.mailbox().registration_version(), 2);
}

#[tokio::test]
async fn a_register_answered_quota_exceeded_is_sent_again_after_60_seconds_not_on_every_tick() {
    retried_after_60_seconds(quota_exceeded(), RotationRetryCause::QuotaExceeded).await;
}

#[tokio::test]
async fn a_register_with_no_answer_is_sent_again_after_60_seconds_not_on_every_tick() {
    retried_after_60_seconds(TransportError::TimedOut, RotationRetryCause::NoAnswer).await;
}

#[tokio::test]
async fn a_register_with_no_answer_is_sent_again_as_the_same_signed_bytes() {
    let scene = due_scene();
    scene
        .mesh
        .answer_registrations(vec![Err(TransportError::TimedOut)]);
    let messenger = scene.messenger();
    run_on(&scene, &messenger).await;
    scene.advance(Duration::from_secs(60));

    run_on(&scene, &messenger).await;

    let attempts = scene.mesh.register_attempts();
    assert_eq!(attempts.len(), 2);
    assert_eq!(
        attempts[0].content_bytes(),
        attempts[1].content_bytes(),
        "a second signature is other bytes, which the node refuses"
    );
}

#[tokio::test]
async fn the_wait_doubles_on_every_failure_up_to_the_cap() {
    let scene = due_scene();
    scene.mesh.answer_registrations(vec![
        Err(quota_exceeded()),
        Err(quota_exceeded()),
        Err(quota_exceeded()),
    ]);
    let messenger = scene.messenger();
    run_on(&scene, &messenger).await;

    // The waits after the first three failures: 60 s, 120 s, 240 s.
    for (wait, sent) in [(60_u64, 2_usize), (120, 3), (240, 4)] {
        scene.advance(Duration::from_secs(wait - 1));
        run_on(&scene, &messenger).await;
        assert_eq!(
            scene.mesh.register_attempts().len(),
            sent - 1,
            "one second before the wait of {wait} s is over"
        );
        scene.advance(Duration::from_secs(1));
        run_on(&scene, &messenger).await;
        assert_eq!(scene.mesh.register_attempts().len(), sent, "after {wait} s");
    }
    assert_eq!(scene.mesh.registered_versions(), vec![2], "the fourth send");
}

#[tokio::test]
async fn a_round_pending_on_the_grant_messages_is_not_sent_again_on_every_tick() {
    let scene = due_scene();
    let messenger = scene.messenger();

    let first = run_into(&scene, &messenger, Queue::refusing()).await;

    assert_eq!(outcomes(&first), vec![MESSAGES_PENDING]);
    let asked = scene.mesh.asks().len();
    assert!(asked > 0, "the lists of the correspondents were read");
    for _tick in 1..=5 {
        scene.advance(TICK);
        let again = run_on(&scene, &messenger).await;
        assert_eq!(outcomes(&again), vec![MESSAGES_PENDING]);
        assert_eq!(again.queue.batches(), 0, "nothing is put again");
    }
    assert_eq!(
        scene.mesh.asks().len(),
        asked,
        "no list is fetched again and no message sealed again"
    );
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
}

#[tokio::test]
async fn a_round_pending_on_the_grant_messages_is_taken_up_at_the_next_open() {
    let scene = due_scene();
    run_into(&scene, &scene.messenger(), Queue::refusing()).await;

    let next_open = run_on(&scene, &scene.messenger()).await;

    assert_eq!(outcomes(&next_open), vec![RoundOutcome::Completed]);
    assert_eq!(next_open.queue.recipients().len(), 1);
    assert_eq!(
        scene.mesh.registered_versions(),
        vec![2],
        "no second version"
    );
}

#[tokio::test]
async fn a_round_whose_messages_failed_never_stops_a_later_round_of_the_same_mailbox() {
    let mut scene = due_scene();
    run_into(&scene, &scene.messenger(), Queue::refusing()).await;
    // A later revocation, after the first round was sealed, is a round of its
    // own for the same mailbox.
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    let messenger = scene.messenger();

    let both = run_into(&scene, &messenger, Queue::refusing()).await;

    assert_eq!(
        outcomes(&both),
        vec![MESSAGES_PENDING, MESSAGES_PENDING],
        "the first round fails again and the second one still ran"
    );
    assert_eq!(
        scene.mesh.registered_versions(),
        vec![2, 3],
        "version 3 reached the class U node in the same run"
    );
    let (asked, dialled) = (scene.mesh.asks().len(), scene.mesh.own_connections().len());
    for _tick in 1..=5 {
        scene.advance(TICK);
        let again = run_on(&scene, &messenger).await;
        assert_eq!(outcomes(&again), vec![MESSAGES_PENDING, MESSAGES_PENDING]);
        assert_eq!(again.queue.batches(), 0, "neither batch is put again");
    }
    assert_eq!(scene.mesh.asks().len(), asked, "no list is fetched again");
    assert_eq!(scene.mesh.own_connections().len(), dialled, "no dial");
}

#[tokio::test]
async fn a_registration_that_ended_with_a_refusal_is_not_tried_again_before_the_next_open() {
    let scene = due_scene();
    scene
        .mesh
        .answer_registrations(vec![Err(TransportError::Rejected(
            ErrorCode::RegistrationClosed,
        ))]);
    let messenger = scene.messenger();

    let first = run_on(&scene, &messenger).await;

    assert_eq!(outcomes(&first), vec![REGISTRATION_PENDING]);
    assert!(
        messenger.rotation_status().is_empty(),
        "a refusal is no wait: the status is for the retry"
    );
    for _tick in 1..=7 {
        scene.advance(Duration::from_hours(1));
        let again = run_on(&scene, &messenger).await;
        assert_eq!(outcomes(&again), vec![REGISTRATION_PENDING]);
    }
    assert_eq!(scene.mesh.register_attempts().len(), 1);

    let next_open = run_on(&scene, &scene.messenger()).await;

    assert_eq!(outcomes(&next_open), vec![RoundOutcome::Completed]);
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
}

#[tokio::test]
async fn a_node_that_cannot_be_reached_is_not_dialled_again_before_the_next_open() {
    let scene = due_scene();
    scene.mesh.take_class_u_down();
    let messenger = scene.messenger();

    let first = run_on(&scene, &messenger).await;
    scene.mesh.bring_class_u_up();
    scene.advance(TICK);
    let again = run_on(&scene, &messenger).await;

    assert_eq!(outcomes(&first), vec![REGISTRATION_PENDING]);
    assert_eq!(outcomes(&again), vec![REGISTRATION_PENDING]);
    assert_eq!(
        scene.mesh.own_connections().len(),
        1,
        "one dial in this open"
    );
    assert_eq!(scene.mesh.registered_versions(), Vec::<u64>::new());
}

#[tokio::test(start_paused = true)]
async fn the_driver_waits_on_the_schedule_and_not_on_its_tick() {
    let scene = due_scene();
    scene.mesh.answer_registrations(vec![Err(quota_exceeded())]);

    let (attempts_while_waiting, reached) = driven(&scene, TEST_TICK, async |scene| {
        let first = timeout_for(|| scene.mesh.register_attempts().len() == 1).await;
        assert!(first, "the call at the open sent the Register");
        // Ten ticks of the driver (the tokio clock is paused, so the sleep ends
        // only after the driver's own ticks ran), the clock at 30 s of the 60 s wait.
        scene.advance(Duration::from_secs(30));
        TokioTimer.sleep(TEST_TICK * 10).await;
        let waiting = scene.mesh.register_attempts().len();
        scene.advance(Duration::from_secs(30));
        (waiting, registered(scene, 1).await)
    })
    .await;

    assert_eq!(attempts_while_waiting, 1, "ten ticks, one send");
    assert!(reached, "no registration came within {DEADLINE:?}");
    assert_eq!(scene.mesh.register_attempts().len(), 2);
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
}

/// Whether `condition` came true within [`DEADLINE`] of virtual time.
async fn timeout_for(condition: impl Fn() -> bool) -> bool {
    timeout(&TokioTimer, DEADLINE, async {
        while !condition() {
            TokioTimer.sleep(TEST_TICK).await;
        }
    })
    .await
    .is_ok()
}
