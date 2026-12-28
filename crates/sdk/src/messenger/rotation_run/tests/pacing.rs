// SPDX-License-Identifier: AGPL-3.0-only
//! The pace of a round that is pending and of the messages after it (ADR 0021 sections 2.3.1 and
//! 2.15; ADR 0025 rows W6 and W8): whatever ended the attempt, it is tried again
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
    AFTER_EVERY_DEADLINE, Run, SEED_B,
    driver::{DEADLINE, TEST_TICK, driven, registered},
    due_scene,
    mesh::{Ask, Mesh},
    outcomes,
    scene::{OWN_NODE, Scene, two_node_roles},
};
use crate::{
    error::{IntroSendError, TransportError},
    mailbox_vault::RegisteredAt as _,
    messenger::{Messenger, PendingStep, RoundOutcome},
    port::{DirectoryConnector, NodeConnector},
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

/// One run of the open `messenger`.
pub(super) async fn run_on(scene: &Scene, messenger: &Messenger<'_, Mesh>) -> Run {
    let network = SdkNetworkId::from_proto(scene.network.clone());
    messenger
        .run_due_rotations(&network, &two_node_roles())
        .await
}

const REGISTRATION_PENDING: RoundOutcome = RoundOutcome::Pending(PendingStep::Registration);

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
    run_on(&scene, &messenger).await.unwrap();
    scene.advance(Duration::from_secs(60));

    run_on(&scene, &messenger).await.unwrap();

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
    run_on(&scene, &messenger).await.unwrap();

    // The waits after the first three failures: 60 s, 120 s, 240 s.
    for (wait, sent) in [(60_u64, 2_usize), (120, 3), (240, 4)] {
        scene.advance(Duration::from_secs(wait - 1));
        run_on(&scene, &messenger).await.unwrap();
        assert_eq!(
            scene.mesh.register_attempts().len(),
            sent - 1,
            "one second before the wait of {wait} s is over"
        );
        scene.advance(Duration::from_secs(1));
        run_on(&scene, &messenger).await.unwrap();
        assert_eq!(scene.mesh.register_attempts().len(), sent, "after {wait} s");
    }
    assert_eq!(scene.mesh.registered_versions(), vec![2], "the fourth send");
}

#[tokio::test]
async fn a_message_that_got_no_ticket_after_a_round_is_not_sent_again_on_every_tick() {
    let scene = due_scene();
    let no_ticket = Err::<(), _>(IntroSendError::TicketRefused);
    scene.mesh.answer_intros([no_ticket]);
    let messenger = scene.messenger();

    let first = run_on(&scene, &messenger).await;

    assert_eq!(outcomes(&first), vec![RoundOutcome::Completed]);
    let asked = scene.mesh.asks().len();
    assert!(asked > 0, "the list of the contact was read");
    ticks(&scene, &messenger, 5).await;
    assert_eq!(scene.mesh.asks().len(), asked, "nothing is asked again");
    assert_eq!(scene.told(), Vec::new());

    ticks(&scene, &messenger, 1).await;

    assert_eq!(scene.told(), vec![(scene.correspondents[0].bytes(), 1)]);
    assert_eq!(scene.mesh.registered_versions(), vec![2], "one version");
}

#[tokio::test]
async fn a_message_that_was_left_goes_out_at_the_next_open() {
    let scene = due_scene();
    scene.mesh.take_directory_down();
    run_on(&scene, &scene.messenger()).await.unwrap();
    scene.mesh.bring_directory_up();

    let next_open = run_on(&scene, &scene.messenger()).await;

    assert_eq!(outcomes(&next_open), Vec::new(), "the round is complete");
    assert_eq!(scene.told(), vec![(scene.correspondents[0].bytes(), 1)]);
}

#[tokio::test]
async fn contacts_that_were_not_told_never_stop_a_later_round_of_the_same_mailbox() {
    let mut scene = due_scene();
    scene.mesh.take_directory_down();
    run_on(&scene, &scene.messenger()).await.unwrap();
    // A later revocation, after the first round was sealed, is a round of its
    // own for the same mailbox.
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);

    let later = run_on(&scene, &scene.messenger()).await;

    assert_eq!(outcomes(&later), vec![RoundOutcome::Completed]);
    assert_eq!(scene.mesh.registered_versions(), vec![2, 3]);
}

/// What the messenger shows of what waits: cause and failed attempts, in order.
pub(super) fn shown<C: NodeConnector + DirectoryConnector>(
    messenger: &Messenger<'_, C>,
) -> Vec<(RotationRetryCause, u32)> {
    messenger
        .rotation_status()
        .iter()
        .map(|rotation| (rotation.cause(), rotation.failed_attempts()))
        .collect()
}

/// `count` runs, one after each tick; how each one ended.
pub(super) async fn ticks(
    scene: &Scene,
    messenger: &Messenger<'_, Mesh>,
    count: usize,
) -> Vec<RoundOutcome> {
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
    run_on(&scene, &messenger).await.unwrap();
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
    run_on(&scene, &messenger).await.unwrap();

    scene.advance(Duration::from_hours(8));
    run_on(&scene, &messenger).await.unwrap();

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
    let scene = due_scene();
    let messenger = scene.messenger();
    scene.mesh.take_class_u_down();
    run_on(&scene, &messenger).await.unwrap();
    scene.mesh.bring_class_u_up();

    scene.clock.set_back(Duration::from_hours(1));
    let ended = ticks(&scene, &messenger, 7).await;

    assert!(ended.contains(&RoundOutcome::Completed), "{ended:?}");
    assert!(
        ended[..5].iter().all(|end| *end != RoundOutcome::Completed),
        "the wait restarted: {ended:?}"
    );
}

#[tokio::test]
async fn a_clock_set_back_while_a_contact_waits_delays_it_by_one_wait_and_one_tick() {
    let scene = due_scene();
    let no_ticket = Err::<(), _>(IntroSendError::TicketRefused);
    scene.mesh.answer_intros([no_ticket]);
    let messenger = scene.messenger();
    run_on(&scene, &messenger).await.unwrap();

    scene.clock.set_back(Duration::from_hours(1));
    ticks(&scene, &messenger, 5).await;
    assert_eq!(scene.mesh.intro_attempts(), 1, "the wait restarted");
    ticks(&scene, &messenger, 2).await;

    assert_eq!(scene.told().len(), 1, "within 70 s");
}

#[tokio::test]
async fn a_node_that_is_down_for_a_day_is_dialled_94_times_and_no_further_key_is_made() {
    let scene = due_scene();
    scene.mesh.take_class_u_down();
    let messenger = scene.messenger();
    run_on(&scene, &messenger).await.unwrap();

    for _minute in 1..=24 * 60 {
        scene.advance(SIXTY_SECONDS);
        run_on(&scene, &messenger).await.unwrap();
    }

    assert_eq!(scene.mesh.own_connections().len(), 94);
    assert_eq!(scene.mesh.register_attempts().len(), 0);
    assert_eq!(scene.mailbox().registration_version(), 2, "one key");
    assert_eq!(shown(&messenger), vec![(RotationRetryCause::NoAnswer, 94)]);
    scene.mesh.bring_class_u_up();
    scene.advance(LONGEST_WAIT);
    run_on(&scene, &messenger).await.unwrap();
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
    run_on(&scene, &messenger).await.unwrap();
    for wait in [60, 120, 240, 480] {
        scene.advance(Duration::from_secs(wait));
        run_on(&scene, &messenger).await.unwrap();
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
    run_on(&scene, &messenger).await.unwrap();
    scene.mesh.take_class_u_down();
    scene.advance(SIXTY_SECONDS);
    run_on(&scene, &messenger).await.unwrap();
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
async fn a_contact_that_is_asked_again_opens_no_connection_to_the_own_node() {
    let scene = due_scene();
    let no_ticket = Err::<(), _>(IntroSendError::TicketRefused);
    scene.mesh.answer_intros([no_ticket]);
    let messenger = scene.messenger();
    run_on(&scene, &messenger).await.unwrap();
    scene.mesh.take_class_u_down();

    ticks(&scene, &messenger, 6).await;

    assert_eq!(scene.told().len(), 1);
    assert_eq!(scene.mesh.own_connections().len(), 1);
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
}

/// Another handle of the profile got the version accepted: nothing is left to wait for.
#[tokio::test]
async fn a_version_that_is_recorded_as_accepted_ends_the_wait_with_no_dial() {
    let scene = due_scene();
    scene.mesh.take_class_u_down();
    let messenger = scene.messenger();
    run_on(&scene, &messenger).await.unwrap();
    scene.mesh.bring_class_u_up();
    scene.profile.mark_at(&scene.mailbox(), OWN_NODE).unwrap();
    let dials = scene.mesh.own_connections().len();

    let ended = ticks(&scene, &messenger, 1).await;

    assert_eq!(ended, vec![RoundOutcome::Completed]);
    assert_eq!(scene.mesh.own_connections().len(), dials);
    assert_eq!(messenger.rotation_status(), Vec::new());
}

/// Another handle of the profile completed the round: this one shows no wait for it any more.
#[tokio::test]
async fn a_round_that_is_no_longer_due_leaves_the_status() {
    let scene = due_scene();
    let messenger = scene.messenger();
    scene.mesh.take_class_u_down();
    run_on(&scene, &messenger).await.unwrap();
    scene.mesh.bring_class_u_up();
    assert_eq!(shown(&messenger).len(), 1);
    let other = run_on(&scene, &scene.messenger()).await;
    assert_eq!(outcomes(&other), vec![RoundOutcome::Completed]);

    assert_eq!(ticks(&scene, &messenger, 1).await, Vec::new());

    assert_eq!(shown(&messenger), Vec::new());
}

/// The silent node is not asked again before the wait is over, which starts with the tick that
/// finds nobody else to ask.
#[tokio::test]
async fn a_class_n_node_that_cannot_be_reached_is_asked_again_after_the_wait() {
    let scene = due_scene();
    scene.mesh.take_directory_down();
    let messenger = scene.messenger();
    run_on(&scene, &messenger).await.unwrap();
    scene.mesh.bring_directory_up();
    let dials = scene.mesh.directory_connections().len();

    ticks(&scene, &messenger, 6).await;
    assert_eq!(scene.mesh.directory_connections().len(), dials, "it waits");
    ticks(&scene, &messenger, 1).await;

    assert_eq!(scene.told(), vec![(scene.correspondents[0].bytes(), 1)]);
}

/// A device that a contact added meanwhile is in the list the retry asks for.
#[tokio::test]
async fn a_new_device_of_a_contact_gets_its_message_at_the_next_wait() {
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
    scene.hold_a_grant_of(&contact);
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    scene
        .mesh
        .answer_intros([Err(IntroSendError::TicketRefused)]);
    let messenger = scene.messenger();
    run_on(&scene, &messenger).await.unwrap();
    assert_eq!(scene.told(), Vec::new());

    scene
        .mesh
        .serve_record(account, RecordKind::DeviceList, contact.list_of(2, &[1, 2]));
    scene.advance(SIXTY_SECONDS);
    run_on(&scene, &messenger).await.unwrap();

    assert_eq!(scene.told(), vec![(account, 1), (account, 2)]);
}

/// The trust record of the contact cannot be read, so nothing is sealed for it: the round
/// completes, and only its list is asked for, once for each wait.
#[tokio::test]
async fn a_contact_whose_trust_record_is_damaged_holds_no_round_and_gets_nothing() {
    let scene = due_scene();
    let contact = &scene.correspondents[0];
    scene.profile.damage_trust_record_for_tests(&contact.id());
    let messenger = scene.messenger();

    let first = run_on(&scene, &messenger).await;

    assert_eq!(outcomes(&first), vec![RoundOutcome::Completed]);
    ticks(&scene, &messenger, 6).await;
    let list = Ask::List(contact.bytes());
    let asks = scene.mesh.asks();
    let lists = asks.iter().filter(|(_node, ask)| *ask == list).count();
    assert_eq!((lists, scene.mesh.asks_about(contact.bytes())), (2, 2));
    assert_eq!(scene.told(), Vec::new());
    assert!(scene.armed().contains(&contact.bytes()));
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
