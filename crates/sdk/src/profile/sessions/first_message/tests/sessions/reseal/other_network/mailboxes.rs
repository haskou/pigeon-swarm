// SPDX-License-Identifier: AGPL-3.0-only
//! Which own mailbox a due copy needs an empty read of (ADR 0021 section 2.6.2, "The inbox comes
//! first"): the one of its network and no other, whether it went by `Put` or by an intro node.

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
async fn a_copy_by_put_or_by_intro_needs_a_read_of_its_own_mailbox_and_of_no_other() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let (mut run, by_put) = intro_and_put(&alice, &bob, node, &clock).await;
    let _unread = run.second().await;
    run.pass(WAIT);

    let resealed = run.resend().await;

    assert_eq!((resealed.sent(), resealed.waiting_for_inbox()), (2, 0));
    assert_eq!(core_of(&run, &by_put), AWAITING_RESEALED);
    assert_eq!(run.core(), AWAITING_RESEALED, "the copy by intro");
    run.pass(WAIT);
    let ended = run.resend().await;
    assert_eq!((ended.failed(), ended.waiting_for_inbox()), (2, 0));
    let unacknowledged = Some(failed(FailureReason::Unacknowledged));
    assert_eq!(core_of(&run, &by_put), unacknowledged);
    assert_eq!(run.core(), unacknowledged, "the copy by intro");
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
