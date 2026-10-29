// SPDX-License-Identifier: AGPL-3.0-only
//! The "full answer" flag of one read (ADR 0025 section 2.8.3, N6): the node
//! returns at most `MAX_GET_BLOBS` blobs, so an answer of exactly that many may
//! have more behind it, and one with fewer cannot.

use super::*;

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
