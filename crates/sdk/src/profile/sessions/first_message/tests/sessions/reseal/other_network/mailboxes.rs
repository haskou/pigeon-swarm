// SPDX-License-Identifier: AGPL-3.0-only
//! Which own mailboxes a due copy needs an empty read of (ADR 0021 section 2.6.2, "The inbox comes
//! first"): the one of its network for a copy that only went by `Put`, and every one while a copy
//! that went by an intro node may be acknowledged in another network.

use super::*;

/// Alice, whose first text an intro node took and whose second one is in the mailbox of Bob.
async fn intro_and_put<'a>(
    alice: &'a Party,
    bob: &Party,
    node: OneNode,
    clock: &ManualClock,
) -> (Scene<'a>, MessageId) {
    let mut run = Scene::taken(alice, bob, node, clock.clone()).await;
    keep_grant_of(alice, bob);
    let sent = run
        .messenger
        .send(&mut run.inbox, &run.card, &run.network, b"by put")
        .await
        .unwrap();
    assert!(matches!(sent.devices(), [(_, Delivery::Put)]), "{sent:?}");
    (run, sent.copies()[0].id)
}

fn core_of(run: &Scene<'_>, id: &MessageId) -> Option<CoreState> {
    run.alice.profile.copy_state(&id.to_core()).unwrap()
}

#[tokio::test]
async fn a_mailbox_copy_needs_a_read_of_its_own_mailbox_and_an_intro_copy_of_every_one() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let (mut run, by_put) = intro_and_put(&alice, &bob, node, &clock).await;
    let mut second = run.second().await;
    run.pass(WAIT);

    let report = run.resend().await;

    assert_eq!((report.sent(), report.waiting_for_inbox()), (1, 1));
    assert_eq!(core_of(&run, &by_put), AWAITING_RESEALED);
    assert_eq!(
        run.core(),
        AWAITING_FIRST,
        "the second mailbox was not read"
    );
    assert!(second.inbox.poll().await.unwrap().is_none());
    let read = run.resend().await;
    assert_eq!((read.sent(), read.waiting_for_inbox()), (1, 0));
    assert_eq!(run.core(), AWAITING_RESEALED);
}

#[tokio::test]
async fn a_mailbox_copy_ends_while_the_mailbox_of_another_network_is_never_read() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let (mut run, by_put) = intro_and_put(&alice, &bob, node, &clock).await;
    let _unread = run.second().await;
    run.pass(WAIT);
    run.resend().await;
    run.pass(WAIT);

    let report = run.resend().await;

    assert_eq!((report.failed(), report.waiting_for_inbox()), (1, 1));
    assert_eq!(
        core_of(&run, &by_put),
        Some(failed(FailureReason::Unacknowledged))
    );
    assert_eq!(run.core(), AWAITING_FIRST);
}

#[tokio::test]
async fn a_text_whose_first_copy_went_by_intro_needs_every_mailbox_after_it_went_by_put_too() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    keep_grant_of(&alice, &bob);
    run.pass(WAIT);
    let puts = run.mesh.all_put_attempts();
    assert_eq!(run.resend().await.sent(), 1);
    assert_eq!(run.mesh.all_put_attempts(), puts + 1, "sealed for a Put");
    let mut second = run.second().await;
    run.pass(WAIT);

    let waits = run.resend().await;

    assert_eq!((waits.failed(), waits.waiting_for_inbox()), (0, 1));
    assert_eq!(run.core(), AWAITING_RESEALED);
    assert!(second.inbox.poll().await.unwrap().is_none());
    assert_eq!(run.resend().await.failed(), 1);
    assert_eq!(run.core(), Some(failed(FailureReason::Unacknowledged)));
}

#[tokio::test]
async fn a_copy_of_another_network_ends_only_after_a_read_of_its_own_mailbox() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let (mut run, by_put) = intro_and_put(&alice, &bob, node, &clock).await;
    let mut second = run.second().await;
    run.pass(AGE_LIMIT);
    // The drained mailbox is empty, and the one of the copies was not read since they are due.
    assert!(second.inbox.poll().await.unwrap().is_none());

    let unread = run.resend_in(&mut second).await;

    assert_eq!((unread.failed(), unread.waiting_for_inbox()), (0, 2));
    assert_eq!(core_of(&run, &by_put), AWAITING_FIRST);
    run.read_to_empty().await;
    let report = run.resend_in(&mut second).await;
    assert_eq!((report.failed(), report.waiting_for_inbox()), (2, 0));
    assert!(report.nothing_left());
}
