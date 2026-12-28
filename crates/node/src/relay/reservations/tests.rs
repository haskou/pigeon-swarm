// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of which relays are asked, in which order, and when again. The numbers and the
//! addresses are written out here; the clock stands still until a test moves it.

use std::rc::{Rc, Weak};

use super::*;
use crate::{
    connection_gate::punched,
    peer_cache::test_builders::{dialer, listener as came_in},
};

mod lost;

/// More requests than any node makes.
const MANY: usize = 20;

/// The bulk places of one connection: four, of which a reservation takes some.
#[derive(Default)]
struct Bulk {
    taken: Vec<(ConnectionId, usize, Weak<()>)>,
    full: HashSet<ConnectionId>,
}

impl Bulk {
    fn take(&mut self, connection: ConnectionId) -> Option<Rc<()>> {
        if self.full.contains(&connection) {
            return None;
        }
        let places = Rc::new(());
        self.taken
            .push((connection, PLACES_OF_A_RESERVATION, Rc::downgrade(&places)));
        Some(places)
    }

    /// The bulk places that are held on `connection`.
    fn held_on(&self, connection: ConnectionId) -> usize {
        self.taken
            .iter()
            .filter(|(on, _, places)| *on == connection && places.strong_count() > 0)
            .map(|(_, places, _)| places)
            .sum()
    }
}

/// A node whose connections, clock and bulk places a test moves.
struct Node {
    relays: Reservations<Rc<()>>,
    bulk: Bulk,
    now: Instant,
    connections: usize,
}

impl Node {
    fn wanting(wanted: usize) -> Self {
        Self::with_peers(wanted, [])
    }

    fn with_peers(wanted: usize, configured: impl IntoIterator<Item = PeerId>) -> Self {
        Self {
            relays: Reservations::new(wanted, configured.into_iter().collect()),
            bulk: Bulk::default(),
            now: Instant::now(),
            connections: 0,
        }
    }

    fn opens(&mut self, peer: PeerId, point: &ConnectedPoint) -> ConnectionId {
        self.connections += 1;
        let connection = ConnectionId::new_unchecked(self.connections);
        self.relays.opened(connection, peer, point);
        connection
    }

    /// The node dials a relay at `address`, which says that it is one.
    fn dials(&mut self, relay: PeerId, address: &str) -> ConnectionId {
        let connection = self.opens(relay, &dialer(address.parse().unwrap()));
        self.relays.offers_relay(connection);
        connection
    }

    fn later(&mut self, seconds: u64) {
        self.now += Duration::from_secs(seconds);
    }

    fn ask(&mut self) -> Option<Ask> {
        self.relays
            .ask(self.now, |connection| self.bulk.take(connection))
    }

    /// Asks the next relay, which starts to answer: its connection and the listener.
    fn asks_one(&mut self) -> Option<(ConnectionId, ListenerId)> {
        let connection = self.ask()?.connection;
        let listener = ListenerId::next();
        self.relays.listening(connection, listener);
        Some((connection, listener))
    }

    /// The connections of every relay that is asked now, one after the other.
    fn asks(&mut self) -> Vec<ConnectionId> {
        let mut asked = Vec::new();
        while asked.len() < MANY
            && let Some((connection, _)) = self.asks_one()
        {
            asked.push(connection);
        }
        asked
    }
}

fn id() -> PeerId {
    PeerId::random()
}

/// The address of a relay in the `group`-th IPv4 /16.
fn ipv4(group: u8) -> String {
    format!("/ip4/203.{group}.0.7/tcp/4001")
}

/// An address in the listed /32 and /48 of IPv6.
fn ipv6(allocation: u16, site: u16) -> String {
    format!("/ip6/2a01:{allocation:x}:{site:x}::7/tcp/4001")
}

// ---- Who is asked ----

#[test]
fn a_node_asks_as_many_relays_as_it_wants_and_the_first_ones_first() {
    for wanted in [0, 1, 3, 8] {
        let mut node = Node::wanting(wanted);
        let dialed: Vec<ConnectionId> = (0..10).map(|n| node.dials(id(), &ipv4(n))).collect();

        assert_eq!(node.asks(), dialed[..wanted], "{wanted}");
        assert_eq!(node.relays.held(), wanted);
    }
}

#[test]
fn a_request_names_the_dialed_address_and_the_relay_whether_the_dial_named_it_or_not() {
    let relay = id();
    let mut asked = Vec::new();
    for dialed in [ipv4(1), format!("{}/p2p/{relay}", ipv4(1))] {
        let mut node = Node::wanting(3);
        let connection = node.dials(relay, &dialed);
        let ask = node.ask().unwrap();
        assert_eq!((ask.relay, ask.connection), (relay, connection));
        asked.push(ask.address.to_string());
    }

    let expected = format!("{}/p2p/{relay}/p2p-circuit", ipv4(1));
    assert_eq!(asked, [expected.clone(), expected]);
}

/// An IPv4 /16 and an IPv6 /32 are one group, over any transport and port.
#[test]
fn two_relays_never_stand_in_one_address_group() {
    let neighbours = [
        ("/ip4/203.7.0.1/tcp/4001", "/ip4/203.7.255.9/tcp/4002"),
        ("/ip4/203.7.0.1/tcp/4001", "/ip4/203.7.0.1/udp/9/quic-v1"),
        (
            "/ip6/2a01:db8:1::7/tcp/4001",
            "/ip6/2a01:db8:ffff::9/tcp/4001",
        ),
        // The same host, once as an IPv4 address inside IPv6.
        ("/ip4/203.7.0.1/tcp/4001", "/ip6/::ffff:cb07:9/tcp/4001"),
    ];
    for (one, neighbour) in neighbours {
        let mut node = Node::wanting(3);
        let first = node.dials(id(), one);
        node.dials(id(), neighbour);
        assert_eq!(node.asks(), [first], "{one} and {neighbour}");
    }

    let mut node = Node::wanting(8);
    let apart = [ipv4(7), ipv4(8), ipv6(0xdb8, 1), ipv6(0xdb9, 1)];
    let dialed = apart.map(|address| node.dials(id(), &address));
    assert_eq!(node.asks(), dialed);
}

#[test]
fn a_group_is_free_again_when_its_reservation_ended() {
    let mut node = Node::wanting(3);
    let first = node.dials(id(), "/ip4/203.7.0.1/tcp/4001");
    let neighbour = node.dials(id(), "/ip4/203.7.0.2/tcp/4001");
    assert_eq!(node.asks(), [first]);

    node.relays.closed(first);

    assert_eq!(node.asks(), [neighbour]);
}

#[test]
fn a_peer_that_connected_in_or_made_this_node_dial_is_never_asked() {
    let address: Multiaddr = ipv4(1).parse().unwrap();
    for point in [came_in(address.clone()), punched(address)] {
        let mut node = Node::wanting(3);
        let connection = node.opens(id(), &point);
        node.relays.offers_relay(connection);
        assert_eq!(node.ask(), None, "{point:?}");
    }
}

/// The relay library asks on the first direct connection to a peer, whoever opened it.
#[test]
fn a_relay_whose_first_connection_came_in_is_asked_only_when_that_one_is_gone() {
    let relay = id();
    let mut node = Node::wanting(3);
    let first = node.opens(relay, &came_in(ipv4(1).parse().unwrap()));
    node.relays.offers_relay(first);
    let dialed = node.dials(relay, &ipv4(1));
    assert_eq!(node.ask(), None);

    node.relays.closed(first);

    assert_eq!(node.asks(), [dialed]);
}

#[test]
fn a_peer_is_asked_only_after_it_said_that_it_is_a_relay() {
    let mut node = Node::wanting(3);
    let quiet = node.opens(id(), &dialer(ipv4(1).parse().unwrap()));
    let relay = node.dials(id(), &ipv4(2));
    assert_eq!(node.asks(), [relay]);

    node.relays.offers_relay(quiet);

    assert_eq!(node.asks(), [quiet]);
}

#[test]
fn a_relay_at_a_name_or_behind_another_relay_is_never_asked() {
    let behind = format!("{}/p2p/{}/p2p-circuit", ipv4(1), id());
    for address in ["/dns4/relay.example/tcp/4001", "/memory/7", &behind] {
        let mut node = Node::wanting(3);
        node.dials(id(), address);
        assert_eq!(node.ask(), None, "{address}");
    }
}

#[test]
fn the_peers_of_the_operator_are_asked_before_every_other_relay() {
    let [mine, my_second] = [id(), id()];
    let mut node = Node::with_peers(3, [mine, my_second]);
    let stranger = node.dials(id(), &ipv4(1));
    node.dials(id(), &ipv4(2));
    let first = node.dials(mine, &ipv4(3));
    let second = node.dials(my_second, &ipv4(4));

    assert_eq!(node.asks(), [first, second, stranger]);
}

#[test]
fn a_node_that_others_can_reach_asks_nobody_until_they_no_longer_can() {
    let mut node = Node::wanting(3);
    let relay = node.dials(id(), &ipv4(1));
    node.relays.reachable(true);
    assert_eq!(node.ask(), None);

    node.relays.reachable(false);

    assert_eq!(node.asks(), [relay]);
}

// ---- The bulk places ----

#[test]
fn a_request_has_two_bulk_places_of_its_connection_and_no_second_request_takes_more() {
    let mut node = Node::wanting(3);
    let relays = [1, 2].map(|group| node.dials(id(), &ipv4(group)));

    assert_eq!(node.asks(), relays);
    assert_eq!(node.ask(), None);

    for connection in relays {
        assert_eq!(node.bulk.held_on(connection), 2);
    }
    assert_eq!(node.bulk.taken.len(), 2, "taken once for each");
}

#[test]
fn a_relay_without_free_bulk_places_is_passed_over_and_asked_when_it_has_some() {
    let mut node = Node::wanting(3);
    let busy = node.dials(id(), &ipv4(1));
    let free = node.dials(id(), &ipv4(2));
    node.bulk.full.insert(busy);
    assert_eq!(node.asks(), [free]);
    assert_eq!(node.relays.held(), 1);

    node.bulk.full.clear();

    assert_eq!(node.asks(), [busy], "no pause: the relay refused nothing");
}

#[test]
fn a_request_that_did_not_start_gives_its_places_back_and_makes_no_pause() {
    let mut node = Node::wanting(3);
    let relay = node.dials(id(), &ipv4(1));
    assert_eq!(node.ask().map(|ask| ask.connection), Some(relay));

    node.relays.not_started(relay);

    assert_eq!(node.bulk.held_on(relay), 0);
    assert_eq!(node.relays.held(), 0);
    assert_eq!(node.asks(), [relay]);
}
