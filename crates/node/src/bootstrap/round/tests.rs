// SPDX-License-Identifier: AGPL-3.0-only
//! The state of one round: what is in flight, what authenticated, who failed.

use libp2p::{PeerId, swarm::ConnectionId};

use super::{Round, Source};
use crate::identity::test_keypair;

const TIMEOUT_MS: u64 = 15_000;
const START_MS: u64 = 1_000_000;

fn connection(n: usize) -> ConnectionId {
    ConnectionId::new_unchecked(n)
}

fn peer() -> PeerId {
    test_keypair().public().to_peer_id()
}

fn round_of(dials: &[(usize, PeerId)]) -> Round {
    let mut round = Round::new(Source::Cache, START_MS);
    for (n, peer) in dials {
        round.dialing(connection(*n), *peer);
    }
    round
}

#[test]
fn a_round_with_no_dial_is_settled_and_found_nothing() {
    let round = Round::new(Source::Invitation, START_MS);
    assert!(round.is_settled());
    let outcome = round.into_outcome();
    assert_eq!(outcome.source, Source::Invitation);
    assert!(!outcome.authenticated);
    assert_eq!(outcome.failed.len(), 0);
}

#[test]
fn a_round_is_settled_only_when_every_dial_ended() {
    let (a, b) = (peer(), peer());
    let mut round = round_of(&[(1, a), (2, b)]);
    assert!(!round.is_settled());
    round.authenticated(connection(1));
    assert!(!round.is_settled());
    round.failed(connection(2));
    assert!(round.is_settled());
}

#[test]
fn an_authenticated_dial_marks_the_round_and_a_failed_one_names_its_peer() {
    let (a, b) = (peer(), peer());
    let mut round = round_of(&[(1, a), (2, b)]);
    round.authenticated(connection(1));
    round.failed(connection(2));

    let outcome = round.into_outcome();

    assert!(outcome.authenticated);
    assert_eq!(outcome.failed, vec![b]);
}

#[test]
fn a_connection_that_is_not_a_dial_of_the_round_changes_nothing() {
    let a = peer();
    let mut round = round_of(&[(1, a)]);
    assert!(!round.owns(connection(9)));
    round.authenticated(connection(9));
    round.failed(connection(9));
    round.not_started(connection(9));

    assert!(round.owns(connection(1)));
    let outcome = round.into_outcome();
    assert!(!outcome.authenticated);
    assert_eq!(outcome.failed.len(), 0);
}

#[test]
fn a_dial_that_did_not_start_is_no_failure_of_its_peer() {
    let a = peer();
    let mut round = round_of(&[(1, a)]);
    round.not_started(connection(1));

    assert!(round.is_settled());
    assert_eq!(round.into_outcome().failed.len(), 0);
}

#[test]
fn a_dial_that_ended_cannot_end_again() {
    let a = peer();
    let mut round = round_of(&[(1, a)]);
    round.authenticated(connection(1));
    round.failed(connection(1));

    let outcome = round.into_outcome();
    assert!(outcome.authenticated);
    assert_eq!(outcome.failed.len(), 0);
}

#[test]
fn the_dials_in_flight_fail_at_the_timeout_and_not_a_millisecond_before() {
    let a = peer();
    let mut round = round_of(&[(1, a)]);
    round.expire(START_MS + TIMEOUT_MS - 1, TIMEOUT_MS);
    assert!(!round.is_settled());

    round.expire(START_MS + TIMEOUT_MS, TIMEOUT_MS);

    assert!(round.is_settled());
    assert_eq!(round.into_outcome().failed, vec![a]);
}

#[test]
fn the_cache_is_tried_before_the_invitation_and_nothing_follows_the_invitation() {
    assert_eq!(Source::Cache.following(), Some(Source::Invitation));
    assert_eq!(Source::Invitation.following(), None);
}
