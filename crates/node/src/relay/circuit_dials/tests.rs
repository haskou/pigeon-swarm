// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of when a peer behind a relay is dialed. The clock stands still until a test moves
//! it.

use std::rc::{Rc, Weak};

use super::*;

const RELAY_ADDRESS: &str = "/ip4/203.0.114.7/tcp/4001";

/// What the connection to the relay looks like in a test.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ToTheRelay {
    None,
    Busy,
    Free,
}

/// A dial as a test compares it.
#[derive(Debug, PartialEq, Eq)]
enum Due {
    Relay(Multiaddr),
    Circuit(ConnectionId),
}

/// A node with one peer behind one relay.
struct Node {
    dials: CircuitDials<Rc<()>>,
    relay: PeerId,
    peer: PeerId,
    to_the_relay: ToTheRelay,
    direct: bool,
    places: Vec<Weak<()>>,
    now: Instant,
}

impl Node {
    fn new() -> Self {
        let (relay, peer) = (PeerId::random(), PeerId::random());
        Self {
            dials: CircuitDials::new(&[behind(relay, peer)]),
            relay,
            peer,
            to_the_relay: ToTheRelay::Free,
            direct: false,
            places: Vec::new(),
            now: Instant::now(),
        }
    }

    fn due(&mut self) -> Vec<Due> {
        let Self {
            relay,
            peer,
            to_the_relay,
            direct,
            places,
            ..
        } = self;
        let due = self.dials.due(
            self.now,
            |asked| *direct && asked == *peer,
            |asked| match (asked == *relay, &to_the_relay) {
                (false, _) | (true, ToTheRelay::None) => Way::NotConnected,
                (true, ToTheRelay::Busy) => Way::NoPlace,
                (true, ToTheRelay::Free) => {
                    let place = Rc::new(());
                    places.push(Rc::downgrade(&place));
                    Way::Place(place)
                }
            },
        );
        let whole = behind(self.relay, self.peer);
        due.into_iter()
            .map(|dial| match dial {
                CircuitDial::Relay(address) => Due::Relay(address),
                CircuitDial::Circuit(dial) => {
                    assert_eq!(dial.addresses(), std::slice::from_ref(&whole));
                    Due::Circuit(dial.connection())
                }
            })
            .collect()
    }

    /// The connection of the one circuit that is due now.
    fn circuit(&mut self) -> Option<ConnectionId> {
        match self.due().as_slice() {
            [Due::Circuit(connection)] => Some(*connection),
            _ => None,
        }
    }

    fn places_held(&self) -> usize {
        self.places
            .iter()
            .filter(|place| place.strong_count() > 0)
            .count()
    }

    fn later(&mut self, seconds: u64) {
        self.now += Duration::from_secs(seconds);
    }
}

fn behind(relay: PeerId, peer: PeerId) -> Multiaddr {
    format!("{RELAY_ADDRESS}/p2p/{relay}/p2p-circuit/p2p/{peer}")
        .parse()
        .unwrap()
}

#[test]
fn a_peer_behind_a_relay_has_one_circuit_and_then_none_for_ten_minutes() {
    let mut node = Node::new();
    let connection = node.circuit().unwrap();
    for _ in 0..6 {
        node.later(5);
        assert_eq!(node.due(), [], "the circuit is open");
    }
    node.dials.ended(connection, false, node.now);
    for _ in 0..119 {
        node.later(5);
        assert_eq!(node.due(), [], "inside the ten minutes");
    }

    node.later(5);

    let next = node.circuit();
    assert!(next.is_some_and(|next| next != connection), "{next:?}");
}

#[test]
fn a_circuit_holds_one_bulk_place_from_before_its_dial_to_its_end() {
    for not_started in [true, false] {
        let mut node = Node::new();
        let connection = node.circuit().unwrap();
        assert_eq!(node.places_held(), 1);
        node.due();
        assert_eq!(node.places_held(), 1, "no second one");

        if not_started {
            node.dials.not_started(connection);
        } else {
            node.dials.ended(connection, false, node.now);
        }

        assert_eq!(node.places_held(), 0, "not started: {not_started}");
    }
}

#[test]
fn a_dial_that_did_not_start_is_tried_at_the_next_tick() {
    let mut node = Node::new();
    let first = node.circuit().unwrap();
    assert_eq!(node.circuit(), None, "it runs");

    node.dials.not_started(first);

    assert!(node.circuit().is_some());
}

#[test]
fn the_relay_is_dialed_before_the_circuit() {
    let mut node = Node::new();
    node.to_the_relay = ToTheRelay::None;
    let relay = format!("{RELAY_ADDRESS}/p2p/{}", node.relay);
    let relay = Due::Relay(relay.parse().unwrap());
    assert_eq!(node.due(), [relay]);

    node.to_the_relay = ToTheRelay::Free;

    assert!(node.circuit().is_some());
}

#[test]
fn a_connection_without_a_free_bulk_place_carries_no_circuit_and_makes_no_pause() {
    let mut node = Node::new();
    node.to_the_relay = ToTheRelay::Busy;
    assert_eq!(node.due(), []);

    node.to_the_relay = ToTheRelay::Free;

    assert!(node.circuit().is_some());
}

#[test]
fn a_peer_with_a_direct_connection_is_not_dialed_through_its_relay() {
    let mut node = Node::new();
    node.direct = true;
    assert_eq!(node.due(), []);

    node.direct = false;

    assert!(node.circuit().is_some());
}

/// The pause is for a circuit that led to nothing.
#[test]
fn a_circuit_that_ended_with_a_direct_connection_makes_no_pause() {
    let mut node = Node::new();
    let connection = node.circuit().unwrap();
    node.direct = true;
    node.dials.ended(connection, true, node.now);
    assert_eq!(node.due(), []);

    node.direct = false;

    assert!(node.circuit().is_some());
}

#[test]
fn the_end_of_another_connection_changes_nothing() {
    let mut node = Node::new();
    node.circuit().unwrap();

    node.dials
        .ended(ConnectionId::new_unchecked(usize::MAX), false, node.now);

    assert_eq!((node.due(), node.places_held()), (Vec::new(), 1));
}

#[test]
fn an_address_that_is_not_behind_a_relay_is_none_of_these_dials() {
    let direct = format!("{RELAY_ADDRESS}/p2p/{}", PeerId::random());
    // It names no relay, no peer, or two relays.
    let nameless = format!("{RELAY_ADDRESS}/p2p-circuit/p2p/{}", PeerId::random());
    let nobody = format!("{RELAY_ADDRESS}/p2p/{}/p2p-circuit", PeerId::random());
    let twice = format!("{nobody}/p2p/{}/p2p-circuit", PeerId::random());
    for text in [direct, nameless, nobody, twice] {
        let address: Multiaddr = text.parse().unwrap();
        let mut dials = CircuitDials::<()>::new(&[address]);
        let due = dials.due(Instant::now(), |_| false, |_| Way::Place(()));
        assert_eq!(due.len(), 0, "{text}");
    }
}

impl Node {
    /// The circuit of a pull to `peer`, as `due` would ask for its place.
    fn for_a_pull(&mut self, peer: PeerId) -> ForAPull {
        let Self {
            relay,
            to_the_relay,
            places,
            ..
        } = self;
        self.dials
            .for_a_pull(&behind(*relay, peer), self.now, |asked| {
                assert_eq!(asked, *relay);
                match to_the_relay {
                    ToTheRelay::None => Way::NotConnected,
                    ToTheRelay::Busy => Way::NoPlace,
                    ToTheRelay::Free => {
                        let place = Rc::new(());
                        places.push(Rc::downgrade(&place));
                        Way::Place(place)
                    }
                }
            })
    }

    /// The connection of the circuit that a pull to `peer` gets now.
    fn dialed_for_a_pull(&mut self, peer: PeerId) -> Option<ConnectionId> {
        match self.for_a_pull(peer) {
            ForAPull::Dial(dial) => {
                assert_eq!(dial.addresses(), [behind(self.relay, peer)]);
                Some(dial.connection())
            }
            ForAPull::Runs | ForAPull::No => None,
        }
    }
}

/// The node of a pull is no peer of the operator: the tick never dials it.
#[test]
fn a_pull_gets_one_circuit_and_then_none_for_ten_minutes() {
    let mut node = Node::new();
    node.direct = true;
    let pulled = PeerId::random();
    let connection = node.dialed_for_a_pull(pulled).unwrap();
    assert!(matches!(node.for_a_pull(pulled), ForAPull::Runs));
    assert_eq!(node.places_held(), 1);

    let ended = node.dials.failed(connection, false, node.now);

    assert_eq!(ended, Some(pulled));
    assert!(matches!(node.for_a_pull(pulled), ForAPull::No));
    node.later(59);
    assert_eq!((node.due(), node.places_held()), (vec![], 1));
    node.later(1);
    assert_eq!((node.due(), node.places_held()), (vec![], 0));
    node.later(539);
    assert!(matches!(node.for_a_pull(pulled), ForAPull::No));
    node.later(1);
    assert_eq!(node.due(), []);
    assert_eq!(node.dials.count(), 1, "the peer of the pull is forgotten");
    assert!(node.dialed_for_a_pull(pulled).is_some());
}

/// The peer may be one of the operator too: both have the same circuit and the same pause.
#[test]
fn a_pull_from_a_peer_of_the_operator_opens_no_second_circuit() {
    let mut node = Node::new();
    let peer = node.peer;
    let connection = node.circuit().unwrap();
    assert!(matches!(node.for_a_pull(peer), ForAPull::Runs));

    node.dials.ended(connection, false, node.now);
    assert!(matches!(node.for_a_pull(peer), ForAPull::No));
    node.later(600);

    assert!(node.dialed_for_a_pull(peer).is_some());
    assert_eq!(node.due(), [], "the circuit of the pull runs");
}

#[test]
fn a_circuit_of_a_pull_that_cannot_start_leaves_nothing() {
    let mut node = Node::new();
    let pulled = PeerId::random();
    for way in [ToTheRelay::None, ToTheRelay::Busy] {
        node.to_the_relay = way;
        assert!(matches!(node.for_a_pull(pulled), ForAPull::No));
    }
    node.to_the_relay = ToTheRelay::Free;
    let connection = node.dialed_for_a_pull(pulled).unwrap();

    node.dials.not_started(connection);

    assert_eq!(node.places_held(), 0);
    assert!(node.dialed_for_a_pull(pulled).is_some(), "no pause");
    let direct = format!("{RELAY_ADDRESS}/p2p/{pulled}").parse().unwrap();
    let nothing = node
        .dials
        .for_a_pull(&direct, node.now, |_| Way::Place(Rc::new(())));
    assert!(matches!(nothing, ForAPull::No), "no circuit address");
}
