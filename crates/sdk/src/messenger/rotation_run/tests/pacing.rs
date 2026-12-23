// SPDX-License-Identifier: AGPL-3.0-only
//! The pace of a round that is pending (ADR 0021 sections 2.3.1 and 2.6.1; ADR
//! 0025 rows W6 and W8): whatever ended the attempt, the round is tried again
//! after 60 s, the wait doubling up to 16 min, and is shown as a status; it is
//! never tried again on every tick of the driver, and it needs no new open. One
//! messenger is one open: a test of the retry runs all its ticks on one
//! messenger, and only a test of the next open makes a second one. The clock is
//! the manual wall clock of the scene, moved by hand.

use crate::identifiers::NetworkId as SdkNetworkId;
use std::time::Duration;

use pigeon_crypto::clock::{Timer, timeout};
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::{directory::RecordKind, mailbox_v1::ErrorCode};

use super::{
    AFTER_EVERY_DEADLINE, SEED_B,
    driver::{DEADLINE, TEST_TICK, driven, registered},
    due_scene,
    mesh::Mesh,
    outcomes, outcomes_of,
    queue::{Queue, Run},
    scene::{Scene, two_node_roles},
};
use crate::{
    error::{IntroSendError, SdkError, TransportError},
    messenger::{Messenger, PendingStep, RotationGrantDelivery, RoundOutcome},
    registration::RotationRetryCause,
};

/// The tick of the run while the profile is unlocked (`ROTATION_TICK`).
const TICK: Duration = Duration::from_secs(10);

const SIXTY_SECONDS: Duration = Duration::from_secs(60);

/// The longest wait between two attempts (ADR 0021 section 2.3.1).
const LONGEST_WAIT: Duration = Duration::from_mins(16);

fn quota_exceeded() -> TransportError {
    TransportError::Rejected(ErrorCode::QuotaExceeded)
}

/// One run of the open `messenger` into a queue that takes everything.
pub(super) async fn run_on(scene: &Scene, messenger: &Messenger<'_, Mesh>) -> Run {
    let queue = Queue::default().logging_into(scene.mesh.clone());
    run_into(scene, messenger, queue).await
}

/// One run of the open `messenger` into `queue`.
async fn run_into(scene: &Scene, messenger: &Messenger<'_, Mesh>, queue: Queue) -> Run {
    let report = messenger
        .run_due_rotations(
            &SdkNetworkId::from_proto(scene.network.clone()),
            &two_node_roles(),
            &queue,
        )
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
        vec![(SdkNetworkId::from_proto(scene.network.clone()), cause)],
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

/// What the messenger shows of the rounds that wait: cause and failed attempts, in order.
fn shown(messenger: &Messenger<'_, Mesh>) -> Vec<(RotationRetryCause, u32)> {
    messenger
        .rotation_status()
        .iter()
        .map(|rotation| (rotation.cause(), rotation.failed_attempts()))
        .collect()
}

/// `count` runs, one after each tick; how each one ended.
async fn ticks(scene: &Scene, messenger: &Messenger<'_, Mesh>, count: usize) -> Vec<RoundOutcome> {
    let mut ended = Vec::new();
    for _tick in 0..count {
        scene.advance(TICK);
        ended.extend(outcomes(&run_on(scene, messenger).await));
    }
    ended
}

/// `REGISTRATION_CLOSED` and `INVALID` end the attempt and not the round: the node may still take
/// the old write key, so the same signed bytes go out again after the wait.
#[tokio::test]
async fn a_registration_that_is_refused_waits_and_is_sent_again_as_the_same_bytes() {
    for refusal in [ErrorCode::RegistrationClosed, ErrorCode::Invalid] {
        let scene = due_scene();
        scene
            .mesh
            .answer_registrations(vec![Err(TransportError::Rejected(refusal))]);
        let messenger = scene.messenger();

        let first = run_on(&scene, &messenger).await;

        assert_eq!(outcomes(&first), vec![REGISTRATION_PENDING]);
        assert_eq!(shown(&messenger), vec![(RotationRetryCause::Refused, 1)]);
        assert_eq!(
            ticks(&scene, &messenger, 5).await,
            vec![REGISTRATION_PENDING; 5]
        );
        assert_eq!(scene.mesh.register_attempts().len(), 1, "not before 60 s");
        assert_eq!(
            ticks(&scene, &messenger, 1).await,
            vec![RoundOutcome::Completed]
        );
        let attempts = scene.mesh.register_attempts();
        assert_eq!(attempts.len(), 2);
        assert_eq!(attempts[0].content_bytes(), attempts[1].content_bytes());
        assert_eq!(scene.mesh.registered_versions(), vec![2], "no further key");
        assert_eq!(messenger.rotation_status(), Vec::new());
    }
}

#[tokio::test]
async fn a_node_that_cannot_be_reached_is_dialled_again_after_60_seconds_and_not_on_every_tick() {
    let scene = due_scene();
    scene.mesh.take_class_u_down();
    let messenger = scene.messenger();

    let first = run_on(&scene, &messenger).await;
    scene.mesh.bring_class_u_up();

    assert_eq!(outcomes(&first), vec![REGISTRATION_PENDING]);
    assert_eq!(shown(&messenger), vec![(RotationRetryCause::NoAnswer, 1)]);
    assert_eq!(
        ticks(&scene, &messenger, 5).await,
        vec![REGISTRATION_PENDING; 5]
    );
    assert_eq!(
        scene.mesh.own_connections().len(),
        1,
        "no dial while it waits"
    );
    assert_eq!(
        ticks(&scene, &messenger, 1).await,
        vec![RoundOutcome::Completed]
    );
    assert_eq!(scene.mesh.own_connections().len(), 2, "one dial after 60 s");
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
}

/// The worst moment for a node to come back is just after an attempt failed.
#[tokio::test]
async fn an_app_that_stays_open_registers_the_new_key_one_wait_and_one_tick_after_its_node_is_back()
{
    let scene = due_scene();
    scene.mesh.take_class_u_down();
    let messenger = scene.messenger();
    run_on(&scene, &messenger).await;
    let ticks_in_five_hours = 5 * 360;
    ticks(&scene, &messenger, ticks_in_five_hours).await;
    let dials = scene.mesh.own_connections().len();
    let ticks_in_the_longest_wait = LONGEST_WAIT.as_secs() / TICK.as_secs() + 1;
    for _tick in 0..ticks_in_the_longest_wait {
        ticks(&scene, &messenger, 1).await;
        if scene.mesh.own_connections().len() > dials {
            break;
        }
    }
    assert_eq!(
        scene.mesh.own_connections().len(),
        dials + 1,
        "an attempt just failed"
    );

    scene.mesh.bring_class_u_up();
    let mut waited = Duration::ZERO;
    while scene.mesh.registered_versions().is_empty() && waited <= LONGEST_WAIT + TICK {
        ticks(&scene, &messenger, 1).await;
        waited += TICK;
    }

    assert_eq!(scene.mesh.registered_versions(), vec![2]);
    assert!(waited <= LONGEST_WAIT + TICK, "{waited:?}");
    assert_eq!(messenger.rotation_status(), Vec::new());
    assert_eq!(scene.due_rounds(), Vec::new(), "the round completed");
}

/// The wait runs on the wall clock, so the time asleep counts.
#[tokio::test]
async fn after_a_sleep_the_first_tick_dials_and_a_failure_there_costs_one_wait() {
    let scene = due_scene();
    scene.mesh.take_class_u_down();
    let messenger = scene.messenger();
    run_on(&scene, &messenger).await;

    scene.advance(Duration::from_hours(8));
    run_on(&scene, &messenger).await;

    assert_eq!(scene.mesh.own_connections().len(), 2, "dialled at the wake");
    scene.mesh.bring_class_u_up();
    assert_eq!(
        ticks(&scene, &messenger, 11).await,
        vec![REGISTRATION_PENDING; 11],
        "the second wait is 120 s"
    );
    assert_eq!(
        ticks(&scene, &messenger, 1).await,
        vec![RoundOutcome::Completed]
    );
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
}

#[tokio::test]
async fn a_clock_set_back_while_a_round_waits_delays_it_by_one_wait_and_one_tick() {
    for waits_for_its_messages in [false, true] {
        let scene = due_scene();
        let messenger = scene.messenger();
        if waits_for_its_messages {
            run_into(&scene, &messenger, Queue::refusing()).await;
        } else {
            scene.mesh.take_class_u_down();
            run_on(&scene, &messenger).await;
            scene.mesh.bring_class_u_up();
        }

        scene.clock.set_back(Duration::from_hours(1));
        let ended = ticks(&scene, &messenger, 7).await;

        assert!(
            ended.contains(&RoundOutcome::Completed),
            "within 70 s, messages: {waits_for_its_messages}: {ended:?}"
        );
        assert!(
            ended[..5].iter().all(|end| *end != RoundOutcome::Completed),
            "the wait restarted, messages: {waits_for_its_messages}: {ended:?}"
        );
    }
}

#[tokio::test]
async fn a_node_that_is_down_for_a_day_is_dialled_94_times_and_no_further_key_is_made() {
    let scene = due_scene();
    scene.mesh.take_class_u_down();
    let messenger = scene.messenger();
    run_on(&scene, &messenger).await;

    for _minute in 1..=24 * 60 {
        scene.advance(SIXTY_SECONDS);
        run_on(&scene, &messenger).await;
    }

    assert_eq!(scene.mesh.own_connections().len(), 94);
    assert_eq!(scene.mesh.register_attempts().len(), 0);
    assert_eq!(scene.mailbox().registration_version(), 2, "one key");
    assert_eq!(shown(&messenger), vec![(RotationRetryCause::NoAnswer, 94)]);
    scene.mesh.bring_class_u_up();
    scene.advance(LONGEST_WAIT);
    run_on(&scene, &messenger).await;
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
}

#[tokio::test]
async fn a_node_that_always_answers_denied_gets_at_most_one_further_key_for_each_attempt() {
    let scene = due_scene();
    let denied = || Err(TransportError::Rejected(ErrorCode::Denied));
    scene
        .mesh
        .answer_registrations(std::iter::repeat_with(denied).take(10));
    let messenger = scene.messenger();
    run_on(&scene, &messenger).await;
    for wait in [60, 120, 240, 480] {
        scene.advance(Duration::from_secs(wait));
        run_on(&scene, &messenger).await;
    }

    assert_eq!(scene.mesh.own_connections().len(), 5, "five attempts");
    assert_eq!(
        scene.mesh.registrations_sent(),
        vec![2, 3, 3, 4, 4, 5, 5, 6, 6, 7],
        "each attempt sends the stored version and one further"
    );
    let sent = scene.mesh.register_attempts();
    for pair in sent[1..9].chunks(2) {
        assert_eq!(
            pair[0].content_bytes(),
            pair[1].content_bytes(),
            "the stored version is sent as the bytes signed for it"
        );
    }
    assert_eq!(shown(&messenger), vec![(RotationRetryCause::Refused, 5)]);
}

#[tokio::test]
async fn a_failed_dial_between_two_sends_keeps_the_signed_bytes() {
    let scene = due_scene();
    scene
        .mesh
        .answer_registrations(vec![Err(TransportError::TimedOut)]);
    let messenger = scene.messenger();
    run_on(&scene, &messenger).await;
    scene.mesh.take_class_u_down();
    scene.advance(SIXTY_SECONDS);
    run_on(&scene, &messenger).await;
    scene.mesh.bring_class_u_up();
    scene.advance(2 * SIXTY_SECONDS);

    let last = run_on(&scene, &messenger).await;

    assert_eq!(outcomes(&last), vec![RoundOutcome::Completed]);
    assert_eq!(scene.mesh.own_connections().len(), 3);
    let attempts = scene.mesh.register_attempts();
    assert_eq!(attempts.len(), 2);
    assert_eq!(attempts[0].content_bytes(), attempts[1].content_bytes());
    assert_eq!(scene.mailbox().registration_version(), 2);
}

#[tokio::test]
async fn a_grant_retry_opens_no_connection_to_the_own_node() {
    let scene = due_scene();
    let messenger = scene.messenger();
    let first = run_into(&scene, &messenger, Queue::refusing()).await;
    assert_eq!(outcomes(&first), vec![MESSAGES_PENDING]);
    scene.mesh.take_class_u_down();

    let ended = ticks(&scene, &messenger, 6).await;

    assert_eq!(ended.last(), Some(&RoundOutcome::Completed));
    assert_eq!(scene.mesh.own_connections().len(), 1);
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
}

/// Another handle of the profile got the version accepted: nothing is left to wait for.
#[tokio::test]
async fn a_version_that_is_recorded_as_accepted_ends_the_wait_with_no_dial() {
    let scene = due_scene();
    scene.mesh.take_class_u_down();
    let messenger = scene.messenger();
    run_on(&scene, &messenger).await;
    scene.mesh.bring_class_u_up();
    run_into(&scene, &scene.messenger(), Queue::refusing()).await;
    let dials = scene.mesh.own_connections().len();

    let ended = ticks(&scene, &messenger, 1).await;

    assert_eq!(ended, vec![RoundOutcome::Completed]);
    assert_eq!(scene.mesh.own_connections().len(), dials);
    assert_eq!(messenger.rotation_status(), Vec::new());
}

/// Another handle of the profile completed the round: this one shows no wait for it any more.
#[tokio::test]
async fn a_round_that_is_no_longer_due_leaves_the_status() {
    for waits_for_its_messages in [false, true] {
        let scene = due_scene();
        let messenger = scene.messenger();
        if waits_for_its_messages {
            run_into(&scene, &messenger, Queue::refusing()).await;
        } else {
            scene.mesh.take_class_u_down();
            run_on(&scene, &messenger).await;
            scene.mesh.bring_class_u_up();
        }
        assert_eq!(shown(&messenger).len(), 1);
        let other = run_on(&scene, &scene.messenger()).await;
        assert_eq!(outcomes(&other), vec![RoundOutcome::Completed]);

        assert_eq!(ticks(&scene, &messenger, 1).await, Vec::new());

        assert_eq!(shown(&messenger), Vec::new());
    }
}

#[tokio::test]
async fn the_status_names_every_round_that_waits_and_empties_when_it_completes() {
    let scene = due_scene();
    scene.mesh.take_class_u_down();
    let messenger = scene.messenger();
    assert_eq!(shown(&messenger), Vec::new());
    run_on(&scene, &messenger).await;
    assert_eq!(shown(&messenger), vec![(RotationRetryCause::NoAnswer, 1)]);
    scene.mesh.bring_class_u_up();
    scene.advance(SIXTY_SECONDS);

    run_into(&scene, &messenger, Queue::refusing()).await;

    assert_eq!(
        shown(&messenger),
        vec![(RotationRetryCause::GrantMessages, 1)],
        "the messages have a schedule of their own"
    );
    assert_eq!(
        messenger.rotation_status()[0].network(),
        &SdkNetworkId::from_proto(scene.network.clone())
    );
    scene.advance(SIXTY_SECONDS);
    run_into(&scene, &messenger, Queue::refusing()).await;
    assert_eq!(
        shown(&messenger),
        vec![(RotationRetryCause::GrantMessages, 2)]
    );
    scene.advance(2 * SIXTY_SECONDS);
    let last = run_on(&scene, &messenger).await;
    assert_eq!(outcomes(&last), vec![RoundOutcome::Completed]);
    assert_eq!(shown(&messenger), Vec::new());
}

/// A list that no node gave leaves the round waiting for its messages, as a message no node took.
#[tokio::test]
async fn a_class_n_node_that_cannot_be_reached_is_asked_again_after_the_wait() {
    let scene = due_scene();
    scene.mesh.take_directory_down();
    let messenger = scene.messenger();

    let first = run_on(&scene, &messenger).await;
    scene.mesh.bring_directory_up();

    assert_eq!(outcomes(&first), vec![MESSAGES_PENDING]);
    assert_eq!(
        shown(&messenger),
        vec![(RotationRetryCause::GrantMessages, 1)]
    );
    let mut expected = vec![MESSAGES_PENDING; 5];
    expected.push(RoundOutcome::Completed);
    assert_eq!(ticks(&scene, &messenger, 6).await, expected);
}

#[tokio::test]
async fn a_run_that_fails_on_this_device_waits_and_does_not_ask_the_node_on_every_tick() {
    let scene = due_scene();
    let messenger = scene.messenger();

    let first = run_into(&scene, &messenger, Queue::failing_on_this_device()).await;

    assert_eq!(outcomes(&first), vec![MESSAGES_PENDING]);
    assert_eq!(
        shown(&messenger),
        vec![(RotationRetryCause::LocalFailure, 1)]
    );
    let asked = scene.mesh.asks().len();
    assert_eq!(
        ticks(&scene, &messenger, 5).await,
        vec![MESSAGES_PENDING; 5]
    );
    assert_eq!(scene.mesh.asks().len(), asked);
    assert_eq!(
        ticks(&scene, &messenger, 1).await,
        vec![RoundOutcome::Completed]
    );
}

/// A device that a contact added meanwhile is in the list the retry asks for.
#[tokio::test]
async fn a_new_device_of_a_contact_gets_its_message_at_the_retry() {
    let mut scene = Scene::new(b"public", &[]);
    let contact = scene.correspondent(SEED_B, 2, &[b"public".to_vec()]);
    let account = *contact.id().as_bytes();
    let one_device = contact.list_of(1, &[1]);
    scene
        .mesh
        .serve_record(account, RecordKind::DeviceList, one_device.clone());
    scene
        .profile
        .add_contact_from_answers(&contact.id(), &[(&contact.identity_doc, &one_device)])
        .unwrap();
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    scene
        .mesh
        .answer_intros([Err(IntroSendError::Transport(TransportError::TimedOut))]);
    let messenger = scene.messenger();
    let roles = two_node_roles();
    let queue = RotationGrantDelivery::new(&messenger, &roles);
    let network = SdkNetworkId::from_proto(scene.network.clone());
    let first = messenger.run_due_rotations(&network, &roles, &queue).await;
    assert_eq!(outcomes_of(&first), vec![MESSAGES_PENDING]);

    scene
        .mesh
        .serve_record(account, RecordKind::DeviceList, contact.list_of(2, &[1, 2]));
    scene.advance(SIXTY_SECONDS);
    let retried = messenger.run_due_rotations(&network, &roles, &queue).await;

    assert_eq!(outcomes_of(&retried), vec![RoundOutcome::Completed]);
    assert_eq!(
        scene.mesh.intro_recipients(),
        vec![(account, 1), (account, 2)]
    );
}

/// The run returns the error of the store, and the round waits all the same.
#[tokio::test]
async fn a_record_of_this_device_that_fails_ends_the_run_with_its_error_and_the_round_waits() {
    let scene = due_scene();
    scene
        .profile
        .damage_trust_record_for_tests(&scene.correspondents[0].id());
    let messenger = scene.messenger();

    let first = run_on(&scene, &messenger).await;

    assert!(
        matches!(first.report, Err(SdkError::Store(_))),
        "{:?}",
        first.report
    );
    assert_eq!(
        shown(&messenger),
        vec![(RotationRetryCause::LocalFailure, 1)]
    );
    let dialled = scene.mesh.connections();
    assert_eq!(
        ticks(&scene, &messenger, 5).await,
        vec![MESSAGES_PENDING; 5]
    );
    assert_eq!(scene.mesh.connections(), dialled, "nothing is asked");
    scene.advance(TICK);
    let second = run_on(&scene, &messenger).await;
    assert!(
        matches!(second.report, Err(SdkError::Store(_))),
        "{:?}",
        second.report
    );
    assert_eq!(
        shown(&messenger),
        vec![(RotationRetryCause::LocalFailure, 2)]
    );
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
