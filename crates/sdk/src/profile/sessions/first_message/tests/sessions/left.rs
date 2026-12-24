// SPDX-License-Identifier: AGPL-3.0-only
//! What a resend reports (ADR 0021 section 2.6.2, "What is left"): the copies to send, the copies
//! awaiting their acknowledgement and the time of the next attempt, read from the stored rows after
//! the run, also after a reopen. A step clock moves time; the keys, sessions and rows are real and
//! the node is the mesh double.

use std::time::{Duration, SystemTime};

use pigeon_platform::clock::{Clock, ManualClock};

use super::{
    history::OneNode,
    identity_change::{marks_a_change_of, verifies},
    outbox_paths::roles,
    outbox_resend::{card_at, node_address, refusal},
    pending_scene::{Kept, parties, reconfirms, start, two_devices},
    *,
};
use crate::{
    ContactCard, DeliveryState, Messenger, ResendReport, identifiers::AccountId as SdkAccountId,
    messenger::Delivery,
};

/// The first wait after a failure: 30 s at the default settings, drawn uniformly in 15 s to 30 s.
const FIRST_WAIT_MIN: Duration = Duration::from_secs(15);
const FIRST_WAIT_MAX: Duration = Duration::from_secs(30);

/// The wait before a copy a node took is sealed again, at the default settings.
const RESEAL_WAIT: Duration = Duration::from_hours(72);

/// The time of the report, which must exist.
fn next(report: &ResendReport) -> SystemTime {
    report.next_attempt().expect("something is left")
}

/// How far after `now` the next attempt of `report` is.
fn due_in(report: &ResendReport, now: SystemTime) -> Duration {
    next(report)
        .duration_since(now)
        .expect("the next attempt is not before now")
}

/// Opens the profile file of `party` again on the wall clock of `clock`, the way the next run
/// does: only the database file survives, and the profile reads the time of the test.
pub(super) fn restart_on(party: &mut Party, clock: &ManualClock) {
    let path = party.directory.path().join("profile.db");
    let environment = ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock());
    party.profile = Profile::sharing_the_file(|| {
        Profile::open_or_create_as_device_in(
            &path,
            PASSWORD.as_bytes(),
            &party.seed,
            SdkDeviceId::from_crypto(DeviceId::new(1).unwrap()),
            &environment,
        )
    })
    .unwrap();
}

/// The report says that nothing is left.
fn assert_nothing_left(report: &ResendReport) {
    assert!(report.nothing_left(), "{report:?}");
    assert_eq!(
        (
            report.to_send(),
            report.awaiting_ack(),
            report.next_attempt()
        ),
        (0, 0, None)
    );
}

#[tokio::test]
async fn a_waiting_address_leaves_its_copy_to_send_and_the_end_of_its_wait() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock.clone()).await;
    run.mesh.answer_intros([refusal(), refusal()]);
    let sent = run.send(b"to bob").await.unwrap();
    assert!(
        matches!(sent.devices(), [(_, Delivery::Queued)]),
        "{sent:?}"
    );
    let id = sent.copies()[0].id;

    let refused = run.resend().await.unwrap();

    assert_eq!(
        (refused.sent(), refused.still_queued(), refused.failed()),
        (0, 1, 0)
    );
    assert_eq!((refused.to_send(), refused.awaiting_ack()), (1, 0));
    let wait = due_in(&refused, clock.now());
    assert!(
        (FIRST_WAIT_MIN..=FIRST_WAIT_MAX).contains(&wait),
        "the first wait is 15 s to 30 s: {wait:?}"
    );
    // The address waits: the counts of this run are zero and what is left is the same.
    let waiting = run.resend().await.unwrap();
    assert_eq!(
        (waiting.sent(), waiting.still_queued(), waiting.failed()),
        (0, 0, 0)
    );
    assert_eq!(
        (
            waiting.to_send(),
            waiting.awaiting_ack(),
            waiting.next_attempt()
        ),
        (
            refused.to_send(),
            refused.awaiting_ack(),
            refused.next_attempt()
        ),
        "the rows and the wait say the same"
    );
    // One millisecond before the end of the wait nothing is tried; at it the copy goes.
    run.pass(wait.saturating_sub(Duration::from_millis(1)));
    assert_eq!(run.resend().await.unwrap().sent(), 0);
    assert_eq!(run.state(&id), Some(DeliveryState::Queued));
    run.pass(Duration::from_millis(1));
    let sent_now = run.resend().await.unwrap();
    assert_eq!(sent_now.sent(), 1);
    assert_eq!((sent_now.to_send(), sent_now.awaiting_ack()), (0, 1));
    // The send time is stored in whole seconds, so the wait is short by the fraction the clock
    // had when the copy was taken.
    let wait_left = due_in(&sent_now, clock.now());
    assert!(
        wait_left <= RESEAL_WAIT && wait_left > RESEAL_WAIT.saturating_sub(Duration::from_secs(1)),
        "{wait_left:?}"
    );
}

#[tokio::test]
async fn a_kept_text_is_left_to_send_until_its_keys_arrive() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock.clone()).await;
    run.down();
    let id = run.send(b"to bob").await.unwrap().copies()[0].id;
    assert!(
        matches!(run.resend().await, Err(SdkError::Transport(_))),
        "the list fetch fails"
    );
    run.up();

    let waiting = run.resend().await.unwrap();

    assert_eq!(
        (waiting.sent(), waiting.still_queued()),
        (0, 0),
        "the counts of the run are zero while the address waits"
    );
    assert_eq!((waiting.to_send(), waiting.awaiting_ack()), (1, 0));
    assert!(due_in(&waiting, clock.now()) >= FIRST_WAIT_MIN);
    assert_eq!(run.state(&id), Some(DeliveryState::Pending));
    run.pass(Duration::from_hours(1));
    let moved = run.resend().await.unwrap();
    assert_eq!(moved.sent(), 1);
    assert_eq!((moved.to_send(), moved.awaiting_ack()), (0, 1));
}

#[tokio::test]
async fn a_copy_waiting_for_its_acknowledgement_is_left_until_it_is_sealed_again_and_then_ends() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock.clone()).await;
    let started = clock.now();
    let sent = run.send(b"to bob").await.unwrap();
    assert!(matches!(sent.devices(), [(_, Delivery::Intro)]), "{sent:?}");

    let waiting = run.resend().await.unwrap();

    assert_eq!((waiting.to_send(), waiting.awaiting_ack()), (0, 1));
    assert!(!waiting.nothing_left());
    assert_eq!(
        waiting.next_attempt(),
        Some(started + RESEAL_WAIT),
        "the time of the re-seal, from the sent time of the row"
    );
    run.pass(RESEAL_WAIT.saturating_sub(Duration::from_secs(1)));
    let early = run.resend().await.unwrap();
    assert_eq!(early.sent(), 0);
    assert_eq!(early.next_attempt(), Some(started + RESEAL_WAIT));
    run.pass(Duration::from_secs(1));
    let sealed_again = run.resend().await.unwrap();
    assert_eq!(sealed_again.sent(), 1, "the copy is sealed again once");
    assert_eq!(sealed_again.awaiting_ack(), 1);
    assert_eq!(
        sealed_again.next_attempt(),
        Some(clock.now() + RESEAL_WAIT),
        "the second round waits as long again"
    );
    run.pass(RESEAL_WAIT);
    let ended = run.resend().await.unwrap();
    assert_eq!(ended.failed(), 1);
    assert_nothing_left(&ended);
}

#[tokio::test]
async fn a_closed_send_gate_leaves_the_kept_text_to_send_and_asks_no_node() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock.clone()).await;
    verifies(&alice, &bob);
    run.down();
    run.send(b"to bob").await.unwrap();
    marks_a_change_of(&alice.profile, &bob);
    run.up();
    let requests = run.requests();

    let held = run.resend().await.unwrap();

    assert_eq!((held.to_send(), held.awaiting_ack()), (1, 0));
    assert_eq!(
        held.next_attempt(),
        Some(clock.now()),
        "no address waits: a resend may act at once, and the gate is what holds it"
    );
    assert_eq!(run.requests(), requests);
    reconfirms(&alice, &bob);
    let released = run.resend().await.unwrap();
    assert_eq!((released.to_send(), released.awaiting_ack()), (0, 1));
}

#[tokio::test]
async fn of_two_devices_the_one_that_took_its_copy_awaits_and_the_other_is_left_to_send() {
    let clock = start();
    let (alice, bob, _second, node, second_directory) = two_devices(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock.clone()).await;
    // The resolution and the seal of device 1 connect; device 2 finds no node and is kept.
    run.directory_budget
        .store(2, std::sync::atomic::Ordering::SeqCst);
    let sent = run.send(b"to bob").await.unwrap();
    assert!(
        matches!(
            sent.devices(),
            [(_, Delivery::Intro), (_, Delivery::Queued)]
        ),
        "{sent:?}"
    );
    run.directory_budget
        .store(usize::MAX, std::sync::atomic::Ordering::SeqCst);
    let started = clock.now();

    // The node still serves the bundle of device 1 only: device 2 cannot be sealed yet.
    let report = run.resend().await.unwrap();

    assert_eq!((report.to_send(), report.awaiting_ack()), (1, 1));
    assert_eq!(report.sent(), 0);
    assert!(
        due_in(&report, clock.now()) < RESEAL_WAIT,
        "the retry of device 2 comes before the re-seal of device 1"
    );
    run.swap_directory(second_directory);
    run.pass(Duration::from_hours(1));
    let both = run.resend().await.unwrap();
    assert_eq!(both.sent(), 1, "device 2 is sealed and taken");
    assert_eq!((both.to_send(), both.awaiting_ack()), (0, 2));
    assert_eq!(
        both.next_attempt(),
        Some(started + RESEAL_WAIT),
        "the earlier of the two re-seals: the copy of device 1"
    );
}

#[tokio::test]
async fn after_a_reopen_the_report_of_a_copy_awaiting_its_acknowledgement_is_the_same() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let (mesh, directory) = (node.mesh.clone(), std::sync::Arc::clone(&node.directory));
    let network = SdkNetworkId::from_proto(public());
    let card = card_at(&bob, 1);
    let account = SdkAccountId::from_crypto(bob.account_id());
    let before = {
        let messenger = Messenger::new(
            node,
            &alice.profile,
            std::sync::Arc::new(clock.wall_clock()),
        )
        .unwrap();
        let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
        messenger
            .send(&mut inbox, &card, &network, b"to bob")
            .await
            .unwrap();
        messenger
            .resend_queued(&mut inbox, &account, &card, &network)
            .await
            .unwrap()
    };
    assert_eq!((before.to_send(), before.awaiting_ack()), (0, 1));
    restart_on(&mut alice, &clock);
    let node = OneNode {
        directory,
        mesh: mesh.clone(),
    };
    let messenger = Messenger::new(
        node,
        &alice.profile,
        std::sync::Arc::new(clock.wall_clock()),
    )
    .unwrap();
    let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();

    let after = messenger
        .resend_queued(&mut inbox, &account, &card, &network)
        .await
        .unwrap();

    assert_eq!(
        after, before,
        "the rows alone give the same numbers and time"
    );
    assert_eq!(mesh.stored_intros().len(), 1, "nothing was sent again");
}

#[tokio::test]
async fn after_a_reopen_a_copy_left_to_send_is_counted_again_and_is_due_at_once() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    node.mesh.answer_intros([refusal(), refusal(), refusal()]);
    let (mesh, directory) = (node.mesh.clone(), std::sync::Arc::clone(&node.directory));
    let network = SdkNetworkId::from_proto(public());
    let card = card_at(&bob, 1);
    let account = SdkAccountId::from_crypto(bob.account_id());
    let before = {
        let messenger = Messenger::new(
            node,
            &alice.profile,
            std::sync::Arc::new(clock.wall_clock()),
        )
        .unwrap();
        let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
        messenger
            .send(&mut inbox, &card, &network, b"to bob")
            .await
            .unwrap();
        let waiting = messenger
            .resend_queued(&mut inbox, &account, &card, &network)
            .await
            .unwrap();
        assert!(due_in(&waiting, clock.now()) >= FIRST_WAIT_MIN);
        waiting
    };
    restart_on(&mut alice, &clock);
    let node = OneNode {
        directory,
        mesh: mesh.clone(),
    };
    let messenger = Messenger::new(
        node,
        &alice.profile,
        std::sync::Arc::new(clock.wall_clock()),
    )
    .unwrap();
    let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
    // With the card of another account no node is asked: the report is read from the rows alone.
    let other = ContactCard::new_crypto(&alice.account_id(), &[node_address(1)]).unwrap();

    let after = messenger
        .resend_queued(&mut inbox, &account, &other, &network)
        .await
        .unwrap();

    assert_eq!(
        (after.to_send(), after.awaiting_ack()),
        (before.to_send(), before.awaiting_ack())
    );
    assert_eq!(
        after.next_attempt(),
        Some(clock.now()),
        "the waits were in memory: every address with a copy is due after a reopen"
    );
}
