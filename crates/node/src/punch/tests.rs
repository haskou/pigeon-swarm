// SPDX-License-Identifier: AGPL-3.0-only
//! What hole punching decides before the first byte of an exchange, and what is left of a
//! relayed connection at its end. The behaviour and its handlers run without a swarm, so
//! hundreds of connections cost nothing. The exchange itself is tested over real streams in
//! `tests/integration/hole_punch.rs`.

use std::time::Duration;

use super::*;
use rig::{Kind, Rig, named};

mod rig;

/// Requests that a node takes part in after a rest, and the time for one more.
const BURST: usize = 8;
const ONE_MORE: Duration = Duration::from_secs(10);

#[test]
fn the_node_that_was_asked_opens_the_exchange_once_the_peer_has_proved_itself() {
    let mut rig = Rig::new(named());
    let circuit = rig.open(Kind::Asked);
    assert_eq!(rig.streams(circuit), 0, "the peer proved nothing yet");

    rig.prove(circuit);

    assert_eq!(rig.streams(circuit), 1);
    assert!(!rig.is_closed(circuit));
    assert_eq!(rig.ended(circuit), []);
}

#[test]
fn the_node_that_asked_opens_nothing_and_waits_for_the_other() {
    let mut rig = Rig::new(named());
    let circuit = rig.open(Kind::Asks);
    rig.prove(circuit);

    assert_eq!(rig.streams(circuit), 0);
    assert!(!rig.is_closed(circuit));
    assert_eq!(rig.ended(circuit), []);
}

/// It has nothing to say, so the peer would dial nobody.
#[test]
fn a_node_that_knows_no_address_of_its_own_ends_the_connection_and_opens_no_exchange() {
    let mut rig = Rig::new(PunchRules::default());
    let circuit = rig.open(Kind::Asked);
    rig.prove(circuit);
    rig.assert_ended_without_exchange(circuit, false);
}

/// The dial of the punch would be refused at the gate, after both ends worked for it.
#[test]
fn without_a_place_for_one_more_connection_no_exchange_starts() {
    let mut rig = Rig::new(named());
    let circuit = rig.open(Kind::Asked);
    rig.prove_at(circuit, false, rig.start);
    rig.assert_ended_without_exchange(circuit, false);
}

#[test]
fn a_peer_with_a_proven_direct_connection_needs_no_punch() {
    let mut rig = Rig::new(named());
    let peer = PeerId::random();
    let direct = rig.open_with(peer, Kind::DirectIn);
    rig.prove(direct);

    let circuit = rig.open_with(peer, Kind::Asked);
    rig.prove(circuit);

    rig.assert_ended_without_exchange(circuit, true);
    assert!(!rig.is_closed(direct), "the direct connection stays");
}

/// A socket alone says nothing: anybody can open one and send no proof.
#[test]
fn a_direct_connection_that_proved_nothing_or_is_gone_does_not_stand_for_a_punch() {
    let mut rig = Rig::new(named());
    let peer = PeerId::random();
    rig.open_with(peer, Kind::DirectIn);
    let circuit = rig.open_with(peer, Kind::Asked);
    rig.prove(circuit);
    assert_eq!(rig.streams(circuit), 1, "not proven");

    let mut rig = Rig::new(named());
    let direct = rig.open_with(peer, Kind::DirectOut);
    rig.prove(direct);
    rig.gone(direct);
    let circuit = rig.open_with(peer, Kind::Asked);
    rig.prove(circuit);
    assert_eq!(rig.streams(circuit), 1, "gone");
}

/// Each request can make this node dial four addresses three times, so strangers get only
/// so many of them, whatever relays they come through.
#[test]
fn a_node_takes_part_in_eight_requests_at_once_and_then_in_one_every_ten_seconds() {
    let mut rig = Rig::new(named());
    let request = |rig: &mut Rig, now: Instant| {
        let circuit = rig.open(Kind::Asked);
        rig.prove_at(circuit, true, now);
        let taken = rig.streams(circuit) == 1;
        if !taken {
            rig.assert_ended_without_exchange(circuit, false);
        }
        rig.gone(circuit);
        taken
    };
    let start = rig.start;

    for number in 1..=BURST {
        assert!(request(&mut rig, start), "request {number}");
    }
    assert!(!request(&mut rig, start), "the ninth at once");

    let short_of_it = start + ONE_MORE.saturating_sub(Duration::from_millis(1));
    assert!(!request(&mut rig, short_of_it), "too early");
    assert!(request(&mut rig, start + ONE_MORE), "one more");
    assert!(!request(&mut rig, start + ONE_MORE), "and only one");
}

/// The share is for what strangers ask of this node: its own requests are no part of it.
#[test]
fn the_requests_that_this_node_makes_use_up_no_share() {
    let mut rig = Rig::new(named());
    for _ in 0..2 * BURST {
        let circuit = rig.open(Kind::Asks);
        rig.prove(circuit);
        assert!(!rig.is_closed(circuit));
        rig.gone(circuit);
    }
    let circuit = rig.open(Kind::Asked);
    rig.prove(circuit);
    assert_eq!(rig.streams(circuit), 1);
}

#[test]
fn a_relayed_connection_that_ends_before_its_punch_has_a_result_too() {
    for kind in [Kind::Asked, Kind::Asks] {
        for proven in [false, true] {
            let mut rig = Rig::new(named());
            let circuit = rig.open(kind);
            if proven {
                rig.prove(circuit);
            }
            rig.gone(circuit);
            assert_eq!(rig.ended(circuit), [false], "{kind:?}, proven: {proven}");
        }
    }
}

#[test]
fn a_direct_connection_has_no_punch_that_ends() {
    let mut rig = Rig::new(named());
    for kind in [Kind::DirectIn, Kind::DirectOut] {
        let direct = rig.open(kind);
        rig.prove(direct);
        rig.gone(direct);
        assert_eq!(rig.ended(direct), [], "{kind:?}");
    }
}

/// One hundred connections of every kind, at every point of their life, in the order of an
/// attacker: nothing of them is left, and each relayed one had exactly one result.
#[test]
fn nothing_is_left_of_a_hundred_connections_of_every_kind() {
    let mut rig = Rig::new(named());
    let kinds = [Kind::Asked, Kind::Asks, Kind::DirectIn, Kind::DirectOut];
    let mut open = Vec::new();
    for number in 0..100_usize {
        let connection = rig.open(kinds[number % 4]);
        open.push((connection, kinds[number % 4]));
        if number % 3 != 0 {
            let now = rig.start + Duration::from_secs(number as u64 / 4);
            rig.prove_at(connection, number % 5 != 0, now);
        }
        if number % 7 == 0 {
            rig.gone(connection);
        }
    }
    assert!(rig.punching.held() > 0, "it knows of the open ones");

    for &(connection, _) in &open {
        if rig.is_open(connection) {
            rig.gone(connection);
        }
    }

    assert_eq!(rig.punching.held(), 0);
    for (connection, kind) in open {
        let expected = usize::from(matches!(kind, Kind::Asked | Kind::Asks));
        let ended = rig.ended(connection).len();
        assert_eq!(ended, expected, "{connection} {kind:?}");
    }
}
