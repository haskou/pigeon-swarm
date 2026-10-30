// SPDX-License-Identifier: AGPL-3.0-only
//! The "full answer" flag of one read (ADR 0025 section 2.8.3, N6): the node
//! returns at most `MAX_GET_BLOBS` blobs, so an answer of exactly that many may
//! have more behind it, and one with fewer cannot.

use super::*;
use crate::linking::test_support::{
    NewDevice, ScriptedConnector, manual_clock, millis_now, node_address,
};

fn read_of(total: usize) -> ReadRound {
    ReadRound {
        fresh: vec![vec![0_u8]; total.min(1)],
        total,
    }
}

#[test]
fn an_answer_one_short_of_the_limit_is_not_full() {
    assert!(!PolledRound::of_read(read_of(MAX_GET_BLOBS - 1)).full);
}

#[test]
fn an_answer_of_exactly_the_limit_is_full() {
    assert!(PolledRound::of_read(read_of(MAX_GET_BLOBS)).full);
}

#[test]
fn a_full_answer_with_nothing_fresh_is_still_full_and_reads_as_empty() {
    let round = PolledRound::of_read(ReadRound {
        fresh: Vec::new(),
        total: MAX_GET_BLOBS,
    });
    assert!(round.full);
    assert_eq!(round.outcome, PollOutcome::Empty);
}

#[test]
fn fresh_blobs_are_handed_out_and_an_empty_read_is_empty() {
    let fresh = PolledRound::of_read(read_of(1));
    assert_eq!(fresh.outcome, PollOutcome::Blobs(vec![vec![0_u8]]));
    assert!(!fresh.full);
    assert_eq!(PolledRound::of_read(read_of(0)).outcome, PollOutcome::Empty);
}

#[test]
fn an_expired_or_restarted_round_is_never_full() {
    assert!(!PolledRound::of(PollOutcome::Expired).full);
    assert!(!PolledRound::of(PollOutcome::Restarted).full);
}

/// A published invitation over a scripted node, and a handle on that node's
/// counters.
async fn published_invitation() -> (Invitation<ScriptedConnector>, ScriptedConnector) {
    let clock = manual_clock();
    let placeholder = NewDevice::new(clock.as_ref(), millis_now(clock.as_ref()));
    let (address, peer) = node_address();
    let connector = ScriptedConnector::serving(&peer, &placeholder.bundle);
    let node = connector.sibling();
    let invitation = Invitation::publish(connector, &[address], clock)
        .await
        .expect("published");
    (invitation, node)
}

fn floor_error() -> LinkingError {
    LinkingError::PollIntervalBelowFloor {
        minimum: MIN_RECEIVE_POLL_INTERVAL,
    }
}

#[tokio::test]
async fn next_event_refuses_a_zero_interval_before_reading_the_node() {
    let (mut invitation, node) = published_invitation().await;
    // A blob waits, so a missing check would read it and return it instead of
    // looping forever.
    node.puts.lock().expect("puts").push(b"blob".to_vec());

    let outcome = invitation.next_event(Duration::ZERO).await;

    assert_eq!(outcome, Err(floor_error()));
    assert_eq!(node.read_count(), 0, "the refusal comes before any read");
}

#[tokio::test]
async fn next_event_refuses_an_interval_one_millisecond_below_the_floor_before_reading_the_node() {
    let (mut invitation, node) = published_invitation().await;
    // A blob waits, so a missing check would read it and return it instead of
    // looping forever.
    node.puts.lock().expect("puts").push(b"blob".to_vec());

    let outcome = invitation.next_event(Duration::from_millis(499)).await;

    assert_eq!(outcome, Err(floor_error()));
    assert_eq!(node.read_count(), 0, "the refusal comes before any read");
}

#[tokio::test]
async fn next_event_accepts_an_interval_exactly_at_the_floor() {
    let (mut invitation, node) = published_invitation().await;
    node.puts.lock().expect("puts").push(b"blob".to_vec());

    let outcome = invitation.next_event(Duration::from_millis(500)).await;

    assert_eq!(outcome, Ok(PollOutcome::Blobs(vec![b"blob".to_vec()])));
    assert_eq!(node.read_count(), 1);
}

#[test]
fn the_linking_floor_error_names_only_the_floor() {
    assert_eq!(
        floor_error().to_string(),
        "the poll interval is below the floor of 500 ms"
    );
}
