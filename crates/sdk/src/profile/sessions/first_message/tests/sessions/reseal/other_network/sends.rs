// SPDX-License-Identifier: AGPL-3.0-only
//! What a send and the waits of an address do with the copies of another network: a send in one
//! network goes past them, and a node that failed in one network holds back nothing in another.

use super::*;

#[tokio::test]
async fn a_send_goes_past_the_queued_copy_of_another_network_and_leaves_it() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    let mut second = run.second().await;
    let queued = run.queue(b"queued", false).await;
    let row = |alice: &Party| {
        let mut rows = outbox_rows(alice);
        rows.retain(|(name, _)| name.starts_with("outbox.q.v1."));
        rows
    };
    let before = row(&alice);
    let intros = run.intros();

    let sent = run
        .messenger
        .send(&mut second.inbox, &run.card, &second.network, b"in second")
        .await
        .unwrap();

    assert!(matches!(sent.devices(), [(_, Delivery::Intro)]), "{sent:?}");
    assert_eq!(run.intros(), intros + 1, "the new text only");
    assert!(row(&alice) == before, "the queued copy is untouched");
    run.pass(PAST_THE_WAIT);
    assert_eq!(run.resend().await.sent(), 1);
    assert_eq!(run.state_of(&queued), Some(DeliveryState::Sent));
}

#[tokio::test]
async fn a_send_does_not_move_the_kept_text_of_another_network() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    let second = SdkNetworkId::from_proto(network(b"second"));
    let mut inbox = run
        .messenger
        .publish_inbox(&second, &roles())
        .await
        .unwrap();
    run.down();
    run.send(b"kept").await.unwrap();
    let kept = run.pending_names();
    run.up();
    run.pass(PAST_THE_WAIT);
    let intros = run.mesh.intro_attempts();

    let sent = run
        .messenger
        .send(&mut inbox, &run.card, &second, b"in second")
        .await
        .unwrap();

    assert!(matches!(sent.devices(), [(_, Delivery::Intro)]), "{sent:?}");
    assert_eq!(run.mesh.intro_attempts(), intros + 1, "the new text only");
    assert_eq!(run.pending_names(), kept);
    assert_eq!(run.resend().await.unwrap().sent(), 1);
    assert_eq!(run.pending_names(), [""; 0]);
}

#[tokio::test]
async fn a_failure_in_one_network_makes_the_copies_of_another_wait_for_nothing() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    let mut second = run.second().await;
    run.mesh.answer_intros([refusal(), refusal()]);
    let in_second = run
        .messenger
        .send(&mut second.inbox, &run.card, &second.network, b"in second")
        .await
        .unwrap();
    assert!(matches!(in_second.devices(), [(_, Delivery::Queued)]));
    assert_eq!(counts(&run.resend_in(&mut second).await), (0, 1, 0, 0));
    let in_first = run.queue(b"in first", false).await;

    let report = run.resend().await;

    assert_eq!(
        counts(&report),
        (1, 0, 0, 0),
        "no node failed in its network"
    );
    assert_eq!(run.state_of(&in_first), Some(DeliveryState::Sent));
    let requests = run.requests();
    let waits = run.resend_in(&mut second).await;
    assert_eq!((waits.sent(), waits.to_send()), (0, 1));
    assert_eq!(run.requests(), requests, "a success elsewhere ends no wait");
    run.pass(PAST_THE_WAIT);
    assert_eq!(counts(&run.resend_in(&mut second).await), (1, 0, 0, 0));
    assert_eq!(
        run.state_of(&in_second.copies()[0].id),
        Some(DeliveryState::Sent)
    );
}
