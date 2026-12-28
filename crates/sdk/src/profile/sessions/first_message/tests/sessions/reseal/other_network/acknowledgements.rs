// SPDX-License-Identifier: AGPL-3.0-only
//! The acknowledgement of a text goes out in the network whose mailbox the text came in (ADR 0021
//! section 2.6.2, "Owed acknowledgements"): a drain of another network neither seals nor queues it.

use pigeon_core::outbox::MessageId as TextId;
use pigeon_store::seen_messages::Seen;

use super::super::super::seen_messages::{entry, queued_for, send_id_at};
use super::*;

#[tokio::test]
async fn an_owed_acknowledgement_is_queued_only_in_the_network_its_text_came_in() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let id = TextId::from_bytes([5; 16]);
    let sent_ms = alice.profile.clock_millis().unwrap();
    let text = send_id_at(&bob, &mut alice, b"to alice", id, sent_ms).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    let mut second = run.second().await;
    run.post.hold(vec![text]);
    assert!(run.inbox.poll().await.unwrap().is_some());
    run.post.hold(Vec::new());
    assert!(matches!(entry(&alice, &bob, &id), Some(Seen::Owed(_))));
    // Alice can answer in both networks from now on.
    keep_grant_of(&alice, &bob);
    keep_grant_in(&alice, &bob, b"second");

    run.resend_in_changes_nothing(&mut second).await;

    assert!(matches!(entry(&alice, &bob, &id), Some(Seen::Owed(_))));
    assert_eq!(queued_for(&alice, &bob), 0);
    run.resend().await;
    assert!(matches!(entry(&alice, &bob, &id), Some(Seen::Shown { .. })));
    assert_eq!(queued_for(&alice, &bob), 1);
}

#[tokio::test]
async fn a_resend_with_the_receiver_of_another_network_settles_nothing_that_is_owed_there() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let id = TextId::from_bytes([5; 16]);
    let sent_ms = alice.profile.clock_millis().unwrap();
    let text = send_id_at(&bob, &mut alice, b"to alice", id, sent_ms).await;
    let run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    let mut second = run.second().await;
    run.post.hold(vec![text]);
    assert!(second.inbox.poll().await.unwrap().is_some());
    run.post.hold(Vec::new());
    keep_grant_in(&alice, &bob, b"second");
    let owed = entry(&alice, &bob, &id);
    assert!(matches!(&owed, Some(Seen::Owed(owed)) if owed.network() == b"second"));
    let (rows, requests, reads) = (outbox_rows(&alice), run.requests(), run.reads());

    let refused = run
        .messenger
        .resend_queued(&mut second.inbox, &run.account, &run.card, &run.network)
        .await;

    assert_eq!(refused.unwrap_err(), SdkError::ReceiverOfAnotherNetwork);
    assert_eq!((run.requests(), run.reads()), (requests, reads));
    assert_eq!(entry(&alice, &bob, &id), owed, "it stays owed");
    assert!(outbox_rows(&alice) == rows, "nothing was queued");
    run.resend_in(&mut second).await;
    assert!(matches!(entry(&alice, &bob, &id), Some(Seen::Shown { .. })));
}
