// SPDX-License-Identifier: AGPL-3.0-only
//! A copy that a node took once, was sealed again and still waits to go out (ADR 0021 section
//! 2.6.2): the acknowledgement of its first copy ends it, and it is sent, or ends at its age limit,
//! only when the own mailbox was read to empty. Until then it is not sent, it holds no later text,
//! and the report counts it. The acknowledgement is the real one, sealed by the device of the
//! contact.

use super::super::{
    outbox_paths::{DENIED, PostMode, keep_grant_of},
    pending_scene::remove_own_device,
};
use super::*;
use inbox_first::{AGE_LIMIT, acknowledgement};

pub(super) const QUEUED_AGAIN: Option<CoreState> =
    Some(CoreState::Queued(CopyKind::Message(Round::Reseal)));

/// A second, to stand on either side of a limit.
pub(super) const SECOND: Duration = Duration::from_secs(1);

/// The time between the second seal and the age limit of the text.
fn rest_of_the_age() -> Duration {
    AGE_LIMIT.checked_sub(WAIT).unwrap()
}

impl Scene<'_> {
    /// The wait passes and the node of the contact is down for the second copy.
    async fn seal_again_with_the_node_down(&mut self) {
        self.pass(WAIT);
        self.mesh.answer_intros(
            std::iter::repeat_with(|| Err(IntroSendError::Transport(TransportError::TimedOut)))
                .take(2),
        );
        let report = self.resend().await;
        assert_eq!(counts(&report), (0, 1, 0, 0));
        assert_eq!(self.core(), QUEUED_AGAIN);
    }
}

#[tokio::test]
async fn the_acknowledgement_of_the_first_copy_ends_the_queued_second_one_and_it_is_not_sent() {
    let time = start();
    let (mut alice, bob, node) = parties(&time).await;
    let mut records = records_of(&mut alice);
    let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
    let ack = acknowledgement(&run, &bob, &mut records).await;
    run.seal_again_with_the_node_down().await;
    let attempts = run.mesh.intro_attempts();
    run.post.hold(vec![ack]);

    run.read_to_empty().await;

    assert_eq!(run.state(), Some(DeliveryState::Acknowledged));
    run.pass(Duration::from_hours(1));
    let report = run.resend().await;
    assert_eq!(counts(&report), (0, 0, 0, 0));
    assert!(report.nothing_left());
    assert_eq!(run.mesh.intro_attempts(), attempts);
    assert_eq!(run.state(), Some(DeliveryState::Acknowledged));
}

#[tokio::test]
async fn an_acknowledgement_read_after_a_denied_put_ends_the_second_copy_with_no_intro_copy() {
    // The second seal is denied in the drain that made it, or in a later one that found it queued.
    for queued_before in [false, true] {
        let time = start();
        let (mut alice, bob, node) = parties(&time).await;
        let mut records = records_of(&mut alice);
        let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
        let ack = acknowledgement(&run, &bob, &mut records).await;
        keep_grant_of(&alice, &bob);
        run.pass(WAIT);
        if queued_before {
            run.mesh
                .answer_puts([Err(TransportError::TimedOut), Err(TransportError::TimedOut)]);
            run.resend().await;
            assert_eq!(run.core(), QUEUED_AGAIN);
            run.pass(Duration::from_hours(1));
        }
        // The look of the drain finds the mailbox empty, the read after the `DENIED` does not.
        run.post.arrive_after_a_read(vec![ack]);
        run.mesh.answer_puts([Err(DENIED)]);
        let (intros, puts) = (run.intros(), run.mesh.all_put_attempts());

        let report = run.resend().await;

        assert_eq!(run.state(), Some(DeliveryState::Acknowledged));
        assert_eq!(
            counts(&report),
            (0, 0, 0, 0),
            "queued before: {queued_before}"
        );
        assert!(report.nothing_left());
        assert_eq!(run.mesh.all_put_attempts(), puts + 1);
        assert_eq!(run.intros(), intros, "no intro copy");
    }
}

#[tokio::test]
async fn an_acknowledgement_read_after_a_denied_put_ends_a_second_copy_bound_to_an_intro_node() {
    let time = start();
    let (mut alice, bob, node) = parties(&time).await;
    let mut records = records_of(&mut alice);
    let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
    let ack = acknowledgement(&run, &bob, &mut records).await;
    run.seal_again_with_the_node_down().await;
    keep_grant_of(&alice, &bob);
    run.pass(Duration::from_hours(1));
    // The look of the drain finds the mailbox empty, the read after the `DENIED` does not.
    run.post.arrive_after_a_read(vec![ack]);
    run.mesh.answer_puts([Err(DENIED)]);
    run.mesh.answer_intros([Err(IntroSendError::PutRefused)]);
    let (intros, puts) = (run.mesh.intro_attempts(), run.mesh.all_put_attempts());

    let report = run.resend().await;

    assert_eq!(run.state(), Some(DeliveryState::Acknowledged));
    assert_eq!(counts(&report), (0, 0, 0, 0));
    assert!(report.nothing_left());
    assert_eq!(run.mesh.all_put_attempts(), puts + 1);
    assert_eq!(run.mesh.intro_attempts(), intros, "no intro node is asked");
}

#[tokio::test]
async fn a_copy_sealed_again_waits_for_the_inbox_at_its_age_limit_and_is_not_sent() {
    let time = start();
    let (mut alice, bob, node) = parties(&time).await;
    let mut records = records_of(&mut alice);
    let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
    let ack = acknowledgement(&run, &bob, &mut records).await;
    run.seal_again_with_the_node_down().await;
    run.post.hold(vec![ack]);
    run.pass(rest_of_the_age());
    let (requests, reads) = (run.requests(), run.reads());

    let report = run.resend().await;

    assert_eq!(counts(&report), (0, 0, 0, 0));
    assert_eq!((report.waiting_for_inbox(), report.to_send()), (1, 1));
    assert_eq!(run.core(), QUEUED_AGAIN);
    assert_eq!(run.reads(), reads + 1, "one look");
    assert_eq!(
        run.requests(),
        requests,
        "no node of the contact is asked for a copy that is not sent"
    );

    run.read_to_empty().await;
    assert_eq!(run.state(), Some(DeliveryState::Acknowledged));
}

#[tokio::test]
async fn a_queued_second_copy_is_sent_only_after_an_empty_read() {
    // Soon after the second seal, and one second below the age limit of the text.
    for passed in [
        Duration::from_hours(1),
        rest_of_the_age().checked_sub(SECOND).unwrap(),
    ] {
        let time = start();
        let (alice, bob, node) = parties(&time).await;
        let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
        run.seal_again_with_the_node_down().await;
        run.pass(passed);
        run.post.set_mode(PostMode::Refuses);
        let requests = run.requests();

        let unread = run.resend().await;

        assert_eq!(counts(&unread), (0, 0, 0, 0), "{passed:?}");
        assert_eq!((unread.waiting_for_inbox(), unread.to_send()), (1, 1));
        assert_eq!(run.core(), QUEUED_AGAIN);
        assert_eq!(run.requests(), requests, "no node of the contact is asked");
        run.post.set_mode(PostMode::Answers);
        let reads = run.reads();

        let report = run.resend().await;

        assert_eq!(counts(&report), (1, 0, 0, 0), "{passed:?}");
        assert_eq!(report.waiting_for_inbox(), 0);
        assert_eq!(run.core(), AWAITING_RESEALED);
        assert_eq!(run.reads(), reads + 1, "one look");
    }
}

#[tokio::test]
async fn a_refused_second_copy_ends_only_after_the_mailbox_was_read_to_empty() {
    let time = start();
    let (mut alice, bob, node) = parties(&time).await;
    let mut records = records_of(&mut alice);
    let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
    let ack = acknowledgement(&run, &bob, &mut records).await;
    run.seal_again_with_the_node_down().await;
    run.post.hold(vec![ack]);
    run.pass(Duration::from_hours(1));
    run.mesh.answer_intros([Err(IntroSendError::PutRefused)]);
    let requests = run.requests();

    let report = run.resend().await;

    assert_eq!(counts(&report), (0, 0, 0, 0));
    assert_eq!((report.waiting_for_inbox(), report.to_send()), (1, 1));
    assert_eq!(run.core(), QUEUED_AGAIN);
    assert_eq!(run.requests(), requests, "no node of the contact is asked");
    run.read_to_empty().await;
    assert_eq!(run.state(), Some(DeliveryState::Acknowledged));
}

#[tokio::test]
async fn with_an_empty_mailbox_a_refused_second_copy_ends_as_unreachable() {
    let time = start();
    let (alice, bob, node) = parties(&time).await;
    let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
    run.seal_again_with_the_node_down().await;
    run.pass(Duration::from_hours(1));
    run.mesh.answer_intros([Err(IntroSendError::PutRefused)]);
    let (attempts, reads) = (run.mesh.intro_attempts(), run.reads());

    let report = run.resend().await;

    assert_eq!(counts(&report), (0, 0, 1, 0));
    assert_eq!(report.waiting_for_inbox(), 0);
    assert_eq!(run.core(), Some(failed(FailureReason::Unreachable)));
    assert_eq!(run.reads(), reads + 1, "one look");
    assert_eq!(run.mesh.intro_attempts(), attempts + 1, "one try");
}

#[tokio::test]
async fn at_its_age_limit_a_copy_sealed_again_ends_as_expired_once_the_mailbox_is_empty() {
    let time = start();
    let (alice, bob, node) = parties(&time).await;
    let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
    run.seal_again_with_the_node_down().await;
    run.pass(rest_of_the_age());
    run.post.set_mode(PostMode::Refuses);
    assert_eq!(run.resend().await.waiting_for_inbox(), 1);
    assert_eq!(run.core(), QUEUED_AGAIN);
    run.post.set_mode(PostMode::Answers);
    let attempts = run.mesh.intro_attempts();

    let report = run.resend().await;

    assert_eq!(counts(&report), (0, 0, 1, 0));
    assert_eq!(report.waiting_for_inbox(), 0);
    assert_eq!(run.core(), Some(failed(FailureReason::Expired)));
    assert_eq!(run.mesh.intro_attempts(), attempts);
}

#[tokio::test]
async fn a_new_text_goes_out_past_a_copy_that_waits_for_the_inbox() {
    // Soon after the second seal, and at the age limit of the text.
    for passed in [Duration::from_hours(1), rest_of_the_age()] {
        let time = start();
        let (alice, bob, node) = parties(&time).await;
        let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
        run.seal_again_with_the_node_down().await;
        run.pass(passed);
        run.post.set_mode(PostMode::Refuses);
        let attempts = run.mesh.intro_attempts();

        let sent = run
            .messenger
            .send(&mut run.inbox, &run.card, &run.network, b"later")
            .await
            .unwrap();

        assert!(matches!(sent.devices(), [(_, Delivery::Intro)]), "{sent:?}");
        assert_eq!(run.mesh.intro_attempts(), attempts + 1, "the new text only");
        assert_eq!(run.core(), QUEUED_AGAIN, "the older copy was not sent");
        run.mesh.answer_intros([refusal()]);
        let queued = run
            .messenger
            .send(&mut run.inbox, &run.card, &run.network, b"queued")
            .await
            .unwrap();
        assert!(matches!(queued.devices(), [(_, Delivery::Queued)]));
        run.pass(Duration::from_hours(1));
        let report = run.resend().await;
        assert_eq!((report.sent(), report.waiting_for_inbox()), (1, 1));
        assert_eq!(run.core(), QUEUED_AGAIN);
    }
}

#[tokio::test]
async fn a_copy_that_waits_for_the_inbox_does_not_keep_the_history_the_user_chose_to_delete() {
    let time = start();
    let (alice, bob, node) = parties(&time).await;
    let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
    run.seal_again_with_the_node_down().await;
    for number in 0..120 {
        let old = format!("text {number}");
        assert_eq!(
            alice
                .profile
                .record_sent_text(&bob.account_id(), old.as_bytes()),
            None
        );
    }
    let rows = || {
        pigeon_store::history::usage(&alice.profile.database, &bob.account_id())
            .unwrap()
            .conversation
            .rows()
    };
    let keep = pigeon_core::history::retention::RetentionSetting::new(100).unwrap();
    alice.profile.set_history_retention(Some(keep)).unwrap();
    assert_eq!(rows(), 121, "the copy may still go out");
    run.pass(rest_of_the_age());

    alice.profile.prune_history_when_due();

    assert_eq!(rows(), 100);
    assert_eq!(run.core(), QUEUED_AGAIN, "the prune ends no copy");
}

#[tokio::test]
async fn a_removed_device_ends_its_copy_that_waits_for_the_inbox_without_a_look() {
    let time = start();
    let (alice, bob, node) = parties(&time).await;
    let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
    run.seal_again_with_the_node_down().await;
    run.pass(rest_of_the_age());
    remove_own_device(&alice);
    assert_eq!(
        run.core(),
        Some(CoreState::Sent),
        "a node took the first copy"
    );
    let reads = run.reads();

    let refused = run
        .messenger
        .resend_queued(&mut run.inbox, &run.account, &run.card, &run.network)
        .await;

    assert_eq!(refused, Err(SdkError::OwnDeviceRemoved));
    assert_eq!(run.reads(), reads);
    assert_eq!(run.core(), Some(CoreState::Sent));
}
