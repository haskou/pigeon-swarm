// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the caps of relayed connections, each at its value and one above, and of the
//! rate of a relay on a clock that the tests move. The numbers are written out here.

use std::time::Duration;

use libp2p::multiaddr::Protocol;

use super::*;

/// More connections than any cap lets through.
const MANY: usize = 100;

fn id(n: usize) -> ConnectionId {
    ConnectionId::new_unchecked(n)
}

/// The address of this node at `relay`.
fn at(relay: PeerId) -> Multiaddr {
    "/ip4/203.0.114.7/tcp/4001"
        .parse::<Multiaddr>()
        .unwrap()
        .with(Protocol::P2p(relay))
        .with(Protocol::P2pCircuit)
}

fn behind(relay: PeerId) -> Multiaddr {
    at(relay).with(Protocol::P2p(PeerId::random()))
}

/// A node with a reservation at each of `relays`, whose clock a test moves.
struct Node {
    ledger: RelayedLedger,
    now: Instant,
    connections: usize,
}

impl Node {
    fn reserved(relays: &[PeerId]) -> Self {
        let mut ledger = RelayedLedger::default();
        for relay in relays {
            ledger.reserved_at(*relay);
        }
        Self {
            ledger,
            now: Instant::now(),
            connections: 0,
        }
    }

    fn next(&mut self) -> ConnectionId {
        self.connections += 1;
        id(self.connections)
    }

    fn comes_in(&mut self, relay: PeerId) -> Result<ConnectionId, Refusal> {
        let connection = self.next();
        self.ledger
            .admit_incoming(connection, &at(relay), self.now)
            .map(|()| connection)
    }

    fn dials(&mut self, relay: PeerId) -> Result<ConnectionId, Refusal> {
        let connection = self.next();
        self.ledger
            .admit_outgoing(connection, &behind(relay))
            .map(|()| connection)
    }

    /// How many connections of a relay that opens one after the other, without a pause, are
    /// taken now. Each ends before the next.
    fn taken_in_a_row(&mut self, relay: PeerId) -> usize {
        let mut taken = 0;
        for _ in 0..MANY {
            if let Ok(connection) = self.comes_in(relay) {
                self.ledger.forget(connection);
                taken += 1;
            }
        }
        taken
    }
}

fn relays<const N: usize>() -> [PeerId; N] {
    std::array::from_fn(|_| PeerId::random())
}

#[test]
fn a_relay_without_a_reservation_of_this_node_brings_nobody() {
    let [relay, stranger] = relays();
    let mut node = Node::reserved(&[relay]);
    assert_eq!(node.comes_in(stranger), Err(Refusal::UnknownRelay));
    assert_eq!(node.ledger.held(), 0, "a refusal records nothing");
    assert!(node.comes_in(relay).is_ok());

    node.ledger.lost(relay);

    assert_eq!(node.comes_in(relay), Err(Refusal::UnknownRelay));
    assert_eq!(node.ledger.held(), 1, "the open connection stays");
}

/// The relay is the peer right before the circuit part.
#[test]
fn an_address_that_names_no_relay_or_another_peer_elsewhere_is_refused() {
    let [relay, other] = relays();
    let nameless: Multiaddr = "/ip4/203.0.114.7/tcp/4001/p2p-circuit".parse().unwrap();
    let names_it_later = at(other).with(Protocol::P2p(relay));
    let mut ledger = RelayedLedger::default();
    ledger.reserved_at(relay);

    for local in [nameless, names_it_later] {
        assert_eq!(
            ledger.admit_incoming(id(1), &local, Instant::now()),
            Err(Refusal::UnknownRelay),
            "{local}"
        );
    }
}

#[test]
fn a_relay_brings_two_connections_at_once_and_all_relays_six() {
    let picked: [PeerId; 4] = relays();
    let mut node = Node::reserved(&picked);
    let mut held = Vec::new();
    for relay in &picked[..3] {
        held.push(node.comes_in(*relay).unwrap());
        held.push(node.comes_in(*relay).unwrap());
        assert_eq!(node.comes_in(*relay), Err(Refusal::PerRelay));
    }
    assert_eq!(node.ledger.held(), 6);

    assert_eq!(node.comes_in(picked[3]), Err(Refusal::RelayedIncoming));

    node.ledger.forget(held[0]);
    assert!(node.comes_in(picked[3]).is_ok(), "the place is free");
}

#[test]
fn a_finished_handshake_keeps_its_place() {
    let [relay] = relays();
    let mut node = Node::reserved(&[relay]);
    for _ in 0..2 {
        let connection = node.comes_in(relay).unwrap();
        let peer = PeerId::random();
        assert_eq!(node.ledger.admit_established(connection, peer), Ok(()));
    }

    assert_eq!(node.comes_in(relay), Err(Refusal::PerRelay));
}

#[test]
fn this_node_opens_two_connections_through_one_relay_and_four_in_all() {
    let [first, second, third] = relays();
    // No reservation is needed for the way out.
    let mut node = Node::reserved(&[]);
    let one = node.dials(first).unwrap();
    assert!(node.dials(first).is_ok());
    assert_eq!(node.dials(first), Err(Refusal::PerRelay));
    assert!(node.dials(second).is_ok());
    assert!(node.dials(second).is_ok());
    assert_eq!(node.dials(third), Err(Refusal::RelayedOutgoing));
    assert_eq!(node.ledger.held(), 4);

    node.ledger.forget(one);

    assert!(node.dials(third).is_ok(), "the place is free");
}

#[test]
fn strangers_that_come_in_do_not_use_up_the_way_out_and_the_other_way_round() {
    let picked: [PeerId; 3] = relays();
    let mut node = Node::reserved(&picked);
    for relay in picked {
        node.comes_in(relay).unwrap();
        node.comes_in(relay).unwrap();
    }
    for relay in &picked[..2] {
        assert!(node.dials(*relay).is_ok());
        assert!(node.dials(*relay).is_ok());
    }
    assert_eq!(node.ledger.held(), 10);
    let another = PeerId::random();
    node.ledger.reserved_at(another);
    assert_eq!(node.comes_in(another), Err(Refusal::RelayedIncoming));
    assert_eq!(node.dials(another), Err(Refusal::RelayedOutgoing));

    let mut node = Node::reserved(&picked);
    for relay in [picked[0], picked[0], picked[1], picked[1]] {
        node.dials(relay).unwrap();
    }
    assert!(node.comes_in(picked[0]).is_ok());
}

#[test]
fn a_peer_has_one_relayed_connection_in_whichever_direction_and_through_whichever_relay() {
    for second_comes_in in [true, false] {
        let [first, second] = relays();
        let peer = PeerId::random();
        let mut node = Node::reserved(&[first, second]);
        let one = node.comes_in(first).unwrap();
        assert_eq!(node.ledger.admit_established(one, peer), Ok(()));

        let again = if second_comes_in {
            node.comes_in(second)
        } else {
            node.dials(second)
        };
        assert_eq!(
            node.ledger.admit_established(again.unwrap(), peer),
            Err(Refusal::RelayedPerPeer)
        );
        assert_eq!(node.ledger.held(), 1, "a refused connection is forgotten");

        node.ledger.forget(one);
        let later = node.comes_in(second).unwrap();
        assert_eq!(node.ledger.admit_established(later, peer), Ok(()));
    }
}

#[test]
fn a_connection_that_nobody_admitted_cannot_finish_its_handshake() {
    let mut ledger = RelayedLedger::default();

    assert_eq!(
        ledger.admit_established(id(1), PeerId::random()),
        Err(Refusal::NotPending)
    );
    assert_eq!(ledger.held(), 0);
}

#[test]
fn a_relay_that_opens_without_a_pause_gets_eight_and_then_twelve_a_minute() {
    let [relay, honest] = relays();
    let mut node = Node::reserved(&[relay, honest]);
    assert_eq!(node.taken_in_a_row(relay), 8);
    assert_eq!(node.comes_in(relay), Err(Refusal::RelayRate));
    assert_eq!(node.taken_in_a_row(honest), 8, "a rate for each relay");

    let mut taken = 0;
    for _ in 0..60 {
        node.now += Duration::from_secs(1);
        taken += node.taken_in_a_row(relay);
    }
    assert_eq!(taken, 12, "in one minute");

    node.now += Duration::from_secs(3_600);
    assert_eq!(node.taken_in_a_row(relay), 8, "after a long rest");
}

/// A relay could close the connection and take the next reservation of this node.
#[test]
fn a_reservation_lost_and_made_again_does_not_fill_the_rate_of_the_relay() {
    let [relay] = relays();
    let mut node = Node::reserved(&[relay]);
    assert_eq!(node.taken_in_a_row(relay), 8);

    node.ledger.lost(relay);
    node.ledger.reserved_at(relay);

    assert_eq!(node.taken_in_a_row(relay), 0);
}
