// SPDX-License-Identifier: AGPL-3.0-only
//! The prune of the history retention runs from a receiver once, in the first round that hands out
//! nothing, also when the node refuses a read: not while a blob is waiting and not in a round that
//! takes only linking events.

use std::time::Duration;

use pigeon_core::payload::BlobSource;

use super::doubles::{Fixture, Node, ScriptedOpens};

#[tokio::test]
async fn the_first_round_that_reads_the_mailbox_dry_runs_the_prune() {
    let fixture = Fixture::new();
    let node = Node::default();
    let mut receiver = fixture.receiver(&node);
    assert_eq!(fixture.scene.profile.history_prune_time_for_a_test(), None);

    receiver.poll().await.unwrap();

    assert!(
        fixture
            .scene
            .profile
            .history_prune_time_for_a_test()
            .is_some()
    );
}

#[tokio::test]
async fn no_run_happens_while_a_blob_is_still_waiting_in_the_mailbox() {
    let fixture = Fixture::new();
    let node = Node::default();
    node.put(BlobSource::Mailbox, vec![5_u8; 40]);
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));

    let first = receiver.poll().await.unwrap();

    assert!(first.is_some(), "the blob opened");
    assert_eq!(fixture.scene.profile.history_prune_time_for_a_test(), None);
    receiver.poll().await.unwrap();
    assert!(
        fixture
            .scene
            .profile
            .history_prune_time_for_a_test()
            .is_some()
    );
}

#[tokio::test]
async fn a_round_that_takes_only_linking_events_does_not_run_the_prune() {
    let fixture = Fixture::new();
    let node = Node::default();
    let mut receiver = fixture.receiver(&node);

    receiver.poll_linking().await.unwrap();

    assert_eq!(fixture.scene.profile.history_prune_time_for_a_test(), None);
}

#[tokio::test]
async fn a_node_that_refuses_a_read_does_not_stop_the_prune_and_a_second_refusal_starts_no_other() {
    for (mailbox, intro) in [(true, false), (false, true), (true, true)] {
        let fixture = Fixture::new();
        let node = Node::default();
        node.fail_reads(BlobSource::Mailbox, mailbox);
        node.fail_reads(BlobSource::IntroQueue, intro);
        let mut receiver = fixture.receiver(&node);

        let mut runs = Vec::new();

        for _ in 0..2 {
            let polled = receiver.poll().await;

            assert_eq!(polled.is_err(), mailbox && intro, "both reads failed");
            assert_eq!(receiver.last_mailbox_error().is_some(), mailbox);
            assert_eq!(receiver.last_intro_error().is_some(), intro);
            runs.push(fixture.scene.profile.history_prune_time_for_a_test());
            fixture.scene.clock.advance(Duration::from_mins(1));
        }

        let case = format!("mailbox refused: {mailbox}, intro refused: {intro}");
        assert!(runs[0].is_some(), "{case}");
        assert_eq!(runs[1], runs[0], "a second run in one open, {case}");
    }
}
