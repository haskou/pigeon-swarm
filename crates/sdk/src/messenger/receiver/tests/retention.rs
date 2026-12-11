// SPDX-License-Identifier: AGPL-3.0-only
//! The prune of the history retention runs from a receiver once, in the first round that reads
//! the mailbox and the intro queue with nothing new left: not while a blob is waiting and not in a
//! round that takes only linking events.

use pigeon_core::payload::BlobSource;

use super::doubles::{Fixture, Node, ScriptedOpens};

#[tokio::test]
async fn the_first_round_that_reads_the_mailbox_dry_runs_the_prune() {
    let fixture = Fixture::new();
    let node = Node::default();
    let mut receiver = fixture.receiver(&node);
    assert!(!fixture.scene.profile.history_prune_ran_for_a_test());

    receiver.poll().await.unwrap();

    assert!(fixture.scene.profile.history_prune_ran_for_a_test());
}

#[tokio::test]
async fn no_run_happens_while_a_blob_is_still_waiting_in_the_mailbox() {
    let fixture = Fixture::new();
    let node = Node::default();
    node.put(BlobSource::Mailbox, vec![5_u8; 40]);
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));

    let first = receiver.poll().await.unwrap();

    assert!(first.is_some(), "the blob opened");
    assert!(!fixture.scene.profile.history_prune_ran_for_a_test());
    receiver.poll().await.unwrap();
    assert!(fixture.scene.profile.history_prune_ran_for_a_test());
}

#[tokio::test]
async fn a_round_that_takes_only_linking_events_does_not_run_the_prune() {
    let fixture = Fixture::new();
    let node = Node::default();
    let mut receiver = fixture.receiver(&node);

    receiver.poll_linking().await.unwrap();

    assert!(!fixture.scene.profile.history_prune_ran_for_a_test());
}
