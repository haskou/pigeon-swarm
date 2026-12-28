// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of who gets a place at the relay: each cap at its value and one above, by source
//! level; what a permit gives back; and the rate of a source, on a clock that the tests
//! move. The numbers are written out here, not taken from the code under test.

use std::{collections::HashMap, time::Duration};

use libp2p::relay::{Admission as _, Permit};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

use super::*;
use crate::relay::limits::RelaySettings;

/// The defaults with a rate that no test of a count reaches.
const COUNTED: RelaySettings = RelaySettings {
    max_reservations: 32,
    max_circuits: 16,
    circuit_secs: 30,
    circuit_bytes: 64 * 1024,
    reservation_secs: 15 * 60,
    reservation_burst: 64,
    reservations_per_minute: 60,
    circuit_burst: 64,
    circuits_per_minute: 60,
};

/// The defaults of the design, the rates included.
const DEFAULTS: RelaySettings = RelaySettings {
    reservation_burst: 8,
    reservations_per_minute: 1,
    circuit_burst: 4,
    circuits_per_minute: 2,
    ..COUNTED
};

/// More requests than any cap of the relay.
const MANY: u16 = 200;

fn ipv4(host: u16) -> Multiaddr {
    let [high, low] = host.to_be_bytes();
    format!("/ip4/203.1.{high}.{low}/tcp/4001").parse().unwrap()
}

/// An address of the `site`-th /48 of one /32, in its `subnet`-th /56.
fn ipv6(site: u16, subnet: u8) -> Multiaddr {
    format!("/ip6/2a01:db8:{site:x}:{subnet:x}00::7/tcp/4001")
        .parse()
        .unwrap()
}

/// A relay whose clock stands still until a test moves it.
struct Relay {
    admission: RelayAdmission,
    now: Instant,
    /// The connections that the relay wants closed.
    replaced: UnboundedReceiver<ConnectionId>,
    /// The connection on which each guest asked last.
    asked_on: HashMap<PeerId, ConnectionId>,
    connections: usize,
}

impl Relay {
    fn new(settings: RelaySettings) -> Self {
        let limits = RelayLimits::new(settings).unwrap();
        let prefixes = PrefixLengths::new(32, 56).unwrap();
        let (sender, replaced) = unbounded_channel();
        Self {
            admission: RelayAdmission::new(limits, prefixes, sender),
            now: Instant::now(),
            replaced,
            asked_on: HashMap::new(),
            connections: 0,
        }
    }

    fn later(&mut self, seconds: u64) {
        self.now += Duration::from_secs(seconds);
    }

    /// `peer` asks on a connection of its own for this request.
    fn reserve(&mut self, peer: PeerId, address: &Multiaddr) -> Option<Permit> {
        self.connections += 1;
        let connection = ConnectionId::new_unchecked(self.connections);
        self.asked_on.insert(peer, connection);
        self.admission
            .reserve(peer, connection, address, false, self.now)
    }

    /// `peer` renews on the connection on which it asked last.
    fn renew(&mut self, peer: PeerId, address: &Multiaddr) -> Option<Permit> {
        let connection = self.asked_on[&peer];
        self.admission
            .reserve(peer, connection, address, true, self.now)
    }

    fn connect(&mut self, source: PeerId, address: &Multiaddr, target: PeerId) -> Option<Permit> {
        self.admission.connect(source, address, target, self.now)
    }

    /// How many new peers, one at each of `addresses`, hold a reservation at once.
    fn guests(&mut self, addresses: impl Iterator<Item = Multiaddr>) -> usize {
        let held: Vec<Permit> = addresses
            .filter_map(|address| self.reserve(PeerId::random(), &address))
            .collect();
        held.len()
    }

    /// How many new peers, one at each of `addresses`, hold a circuit at once, each to a
    /// target of its own.
    fn callers(&mut self, addresses: impl Iterator<Item = Multiaddr>) -> usize {
        let held: Vec<Permit> = addresses
            .filter_map(|address| self.connect(PeerId::random(), &address, PeerId::random()))
            .collect();
        held.len()
    }

    /// How many requests for a reservation from `address` the rate lets through now, with
    /// no place held.
    fn reservation_requests(&mut self, address: &Multiaddr) -> usize {
        (0..MANY)
            .filter(|_| self.reserve(PeerId::random(), address).is_some())
            .count()
    }

    /// The same for circuits.
    fn circuit_requests(&mut self, address: &Multiaddr) -> usize {
        (0..MANY)
            .filter(|_| {
                self.connect(PeerId::random(), address, PeerId::random())
                    .is_some()
            })
            .count()
    }
}

fn reservations(max_reservations: u32) -> Relay {
    Relay::new(RelaySettings {
        max_reservations,
        ..COUNTED
    })
}

fn circuits(max_circuits: u32) -> Relay {
    Relay::new(RelaySettings {
        max_circuits,
        ..COUNTED
    })
}

mod moved;

// ---- Reservations ----

#[test]
fn a_relay_has_as_many_reservations_as_its_limit_says() {
    for most in [1, 32, 64] {
        assert_eq!(
            reservations(most).guests((0..MANY).map(ipv4)),
            most as usize
        );
    }
}

/// An eighth of the reservations for an address and for a /48, four times that for a /32.
#[test]
fn a_source_has_its_share_of_the_reservations_at_each_level() {
    for (most, share, allocation) in [(1, 1, 1), (15, 1, 4), (32, 4, 16), (64, 8, 32)] {
        let relay = || reservations(most);

        let one_address = relay().guests((0..MANY).map(|_| ipv4(1)));
        let one_subnet = relay().guests((0..MANY).map(|_| ipv6(1, 1)));
        let one_site = relay().guests((0..=u8::MAX).map(|subnet| ipv6(1, subnet)));
        let one_allocation = relay().guests((0..MANY).map(|site| ipv6(site, 1)));

        assert_eq!(
            [one_address, one_subnet, one_site, one_allocation],
            [share, share, share, allocation],
            "{most}"
        );
    }
}

#[test]
fn two_peers_at_one_address_share_the_place_of_their_prefix() {
    let mut relay = reservations(8);
    let first = relay.reserve(PeerId::random(), &ipv4(1));

    assert!(first.is_some());
    assert!(relay.reserve(PeerId::random(), &ipv4(1)).is_none());
    assert!(relay.reserve(PeerId::random(), &ipv4(2)).is_some());
}

#[test]
fn peers_with_no_ip_address_share_one_source() {
    let nameless: Multiaddr = "/dns4/example.invalid/tcp/4001".parse().unwrap();

    let guests = reservations(32).guests((0..MANY).map(|_| nameless.clone()));

    assert_eq!(guests, 4);
}

#[test]
fn a_renewal_is_granted_at_a_full_relay_and_takes_no_second_place() {
    let mut relay = reservations(1);
    let (guest, other) = (PeerId::random(), PeerId::random());
    let first = relay.reserve(guest, &ipv4(1));
    assert!(first.is_some());

    let renewed = relay.renew(guest, &ipv4(1));
    assert!(renewed.is_some());
    // The relay drops the permit of the first one when it has the second.
    drop(first);
    assert!(
        relay.reserve(other, &ipv4(2)).is_none(),
        "the renewed reservation holds the place"
    );

    drop(renewed);
    let next = relay.reserve(other, &ipv4(2));
    assert!(next.is_some(), "the place came back");
    assert!(relay.reserve(guest, &ipv4(1)).is_none(), "and only once");
}

#[test]
fn a_reservation_that_ends_gives_back_the_place_of_its_source() {
    let mut relay = reservations(32);
    let mut held: Vec<Permit> = (0..4)
        .filter_map(|_| relay.reserve(PeerId::random(), &ipv6(1, 1)))
        .collect();
    assert!(relay.reserve(PeerId::random(), &ipv6(1, 1)).is_none());

    held.pop();

    assert_eq!(relay.guests((0..MANY).map(|_| ipv6(1, 1))), 1);
}

// ---- Circuits ----

#[test]
fn a_relay_has_as_many_circuits_as_its_limit_says() {
    for most in [1, 16, 64] {
        assert_eq!(circuits(most).callers((0..MANY).map(ipv4)), most as usize);
    }
}

#[test]
fn a_source_has_its_share_of_the_circuits_at_each_level() {
    for (most, share, allocation) in [(1, 1, 1), (15, 1, 4), (16, 2, 8), (64, 8, 32)] {
        let relay = || circuits(most);

        let one_address = relay().callers((0..MANY).map(|_| ipv4(1)));
        let one_subnet = relay().callers((0..MANY).map(|_| ipv6(1, 1)));
        let one_site = relay().callers((0..=u8::MAX).map(|subnet| ipv6(1, subnet)));
        let one_allocation = relay().callers((0..MANY).map(|site| ipv6(site, 1)));

        assert_eq!(
            [one_address, one_subnet, one_site, one_allocation],
            [share, share, share, allocation],
            "{most}"
        );
    }
}

#[test]
fn a_peer_has_its_share_of_the_circuits_from_wherever_it_asks() {
    for (most, share) in [(7, 1), (16, 2), (64, 8)] {
        let mut relay = circuits(most);
        let source = PeerId::random();

        let held: Vec<Permit> = (0..MANY)
            .filter_map(|host| relay.connect(source, &ipv4(host), PeerId::random()))
            .collect();

        assert_eq!(held.len(), share, "{most}");
    }
}

#[test]
fn a_target_gets_two_circuits_and_refuses_the_third_from_a_third_address() {
    let mut relay = circuits(64);
    let target = PeerId::random();
    let mut call = |host| relay.connect(PeerId::random(), &ipv4(host), target);

    let (first, second) = (call(1), call(2));
    assert!(first.is_some() && second.is_some());
    assert!(call(3).is_none());

    drop(first);
    let third = call(3);
    assert!(third.is_some());
    assert!(call(4).is_none());
}

#[test]
fn one_source_has_one_circuit_to_one_target() {
    // A second address of the same prefix, and a second /56 of the same /48.
    for (first, second) in [(ipv4(1), ipv4(1)), (ipv6(1, 1), ipv6(1, 2))] {
        let mut relay = circuits(64);
        let target = PeerId::random();
        let held = relay.connect(PeerId::random(), &first, target);
        assert!(held.is_some());

        assert!(relay.connect(PeerId::random(), &second, target).is_none());
        let elsewhere = relay.connect(PeerId::random(), &second, PeerId::random());
        assert!(elsewhere.is_some(), "another target");
        drop(held);

        assert!(relay.connect(PeerId::random(), &second, target).is_some());
    }
}

#[test]
fn two_sites_of_one_provider_have_a_circuit_each_to_one_target() {
    let mut relay = circuits(64);
    let target = PeerId::random();

    let held: Vec<Permit> = (0..MANY)
        .filter_map(|site| relay.connect(PeerId::random(), &ipv6(site, 1), target))
        .collect();

    assert_eq!(held.len(), 2);
}

#[test]
fn a_refused_circuit_takes_no_place_of_its_source() {
    let mut relay = circuits(16);
    let (source, busy) = (PeerId::random(), PeerId::random());
    let _circuits = [1, 2].map(|host| relay.connect(PeerId::random(), &ipv4(host), busy));
    for _ in 0..3 {
        assert!(relay.connect(source, &ipv4(3), busy).is_none());
    }

    let held: Vec<Permit> = (0..3)
        .filter_map(|_| relay.connect(source, &ipv4(3), PeerId::random()))
        .collect();

    assert_eq!(held.len(), 2);
}

#[test]
fn reservations_and_circuits_have_places_of_their_own() {
    let mut relay = Relay::new(RelaySettings {
        max_reservations: 1,
        max_circuits: 1,
        ..COUNTED
    });
    let peer = PeerId::random();

    let reservation = relay.reserve(peer, &ipv4(1));
    let circuit = relay.connect(peer, &ipv4(1), PeerId::random());

    assert!(reservation.is_some() && circuit.is_some());
    assert!(relay.reserve(PeerId::random(), &ipv4(2)).is_none());
    assert!(
        relay
            .connect(PeerId::random(), &ipv4(2), PeerId::random())
            .is_none()
    );
}

// ---- The rate of a source ----

#[test]
fn a_source_asks_for_reservations_at_the_rate_of_the_settings() {
    let mut relay = Relay::new(DEFAULTS);
    assert_eq!(relay.reservation_requests(&ipv4(1)), 8);

    relay.later(59);
    assert_eq!(relay.reservation_requests(&ipv4(1)), 0);
    relay.later(1);
    assert_eq!(relay.reservation_requests(&ipv4(1)), 1);
    assert_eq!(relay.reservation_requests(&ipv4(2)), 8, "another source");

    relay.later(3_600);
    assert_eq!(relay.reservation_requests(&ipv4(1)), 8);
}

#[test]
fn a_source_asks_for_circuits_at_the_rate_of_the_settings() {
    let mut relay = Relay::new(DEFAULTS);
    assert_eq!(relay.circuit_requests(&ipv4(1)), 4);

    relay.later(29);
    assert_eq!(relay.circuit_requests(&ipv4(1)), 0);
    relay.later(1);
    assert_eq!(relay.circuit_requests(&ipv4(1)), 1);
    assert_eq!(relay.circuit_requests(&ipv4(2)), 4, "another source");
    assert_eq!(relay.reservation_requests(&ipv4(1)), 8, "a rate of its own");
}

#[test]
fn a_rate_counts_a_site_like_an_address_and_a_provider_four_times() {
    // The addresses of one source take turns.
    let site = |request: u16| ipv6(1, request.to_be_bytes()[1]);
    let provider = |request: u16| ipv6(request, 1);
    for (address, reservations, circuits) in [
        (&site as &dyn Fn(u16) -> Multiaddr, 8, 4),
        (&provider, 32, 16),
    ] {
        let mut relay = Relay::new(DEFAULTS);
        let reserved = (0..MANY)
            .filter(|&request| relay.reserve(PeerId::random(), &address(request)).is_some())
            .count();
        let connected = (0..MANY)
            .filter(|&request| {
                relay
                    .connect(PeerId::random(), &address(request), PeerId::random())
                    .is_some()
            })
            .count();
        assert_eq!((reserved, connected), (reservations, circuits));
    }
}

#[test]
fn a_neighbour_that_spends_the_rate_does_not_cost_a_guest_its_renewal() {
    let mut relay = Relay::new(DEFAULTS);
    let guest = PeerId::random();
    let mut place = relay.reserve(guest, &ipv4(1));
    assert!(place.is_some());
    for _ in 0..MANY {
        place = relay.renew(guest, &ipv4(1));
        assert!(place.is_some());
    }
    assert_eq!(
        relay.reservation_requests(&ipv4(1)),
        7,
        "no renewal was counted"
    );

    let renewed = relay.renew(guest, &ipv4(1));
    assert!(renewed.is_some(), "the rate of the address is spent");
    drop((place, renewed));

    assert!(
        relay.renew(guest, &ipv4(1)).is_none(),
        "nothing is held to renew"
    );
}

#[test]
fn a_request_that_finds_no_place_counts_against_the_rate() {
    let mut relay = Relay::new(RelaySettings {
        max_reservations: 1,
        max_circuits: 1,
        ..DEFAULTS
    });
    let guest = relay.reserve(PeerId::random(), &ipv4(1));
    let circuit = relay.connect(PeerId::random(), &ipv4(1), PeerId::random());
    assert!(guest.is_some() && circuit.is_some());
    assert_eq!(relay.reservation_requests(&ipv4(2)), 0);
    assert_eq!(relay.circuit_requests(&ipv4(2)), 0);

    drop((guest, circuit));

    assert_eq!(relay.reservation_requests(&ipv4(2)), 0);
    assert_eq!(relay.circuit_requests(&ipv4(2)), 0);
}

/// What the first of `sources` sources can still ask at once after all of them spent what
/// they had, for reservations and for circuits.
fn left_after(sources: u16) -> (usize, usize) {
    let mut relay = Relay::new(DEFAULTS);
    for source in 0..sources {
        for _ in 0..8 {
            relay.reserve(PeerId::random(), &ipv4(source));
        }
        for _ in 0..4 {
            relay.connect(PeerId::random(), &ipv4(source), PeerId::random());
        }
    }
    (
        relay.reservation_requests(&ipv4(0)),
        relay.circuit_requests(&ipv4(0)),
    )
}

#[test]
fn a_source_that_was_forgotten_for_others_gets_no_full_burst_back() {
    // One source more than each store remembers.
    assert_eq!(left_after(4_097), (0, 0));
}

#[test]
fn a_store_remembers_4096_sources_before_a_new_one_starts_empty() {
    let new_source_after = |sources| {
        let mut relay = Relay::new(DEFAULTS);
        for source in 0..sources {
            relay.reserve(PeerId::random(), &ipv4(source));
            relay.connect(PeerId::random(), &ipv4(source), PeerId::random());
        }
        (
            relay.reservation_requests(&ipv4(sources)),
            relay.circuit_requests(&ipv4(sources)),
        )
    };

    assert_eq!(new_source_after(4_095), (8, 4));
    assert_eq!(new_source_after(4_096), (0, 0));
}

// ---- What the relay library calls ----

#[test]
fn the_library_gets_the_same_answers() {
    let connection = ConnectionId::new_unchecked(1);
    let mut relay = reservations(1);
    let (guest, other, target) = (PeerId::random(), PeerId::random(), PeerId::random());
    let admission = &mut relay.admission;

    let place = admission.admit_reservation(guest, connection, &ipv4(1), false);
    let renewed = admission.admit_reservation(guest, connection, &ipv4(1), true);
    let refused = admission.admit_reservation(other, connection, &ipv4(2), false);
    assert_eq!(
        [place, renewed, refused].map(|permit| permit.is_some()),
        [true, true, false]
    );

    // Two sources to one target, then a third; a source is not a target.
    let held = [
        admission.admit_circuit(guest, connection, &ipv4(1), target),
        admission.admit_circuit(other, connection, &ipv4(2), target),
        admission.admit_circuit(PeerId::random(), connection, &ipv4(3), target),
        admission.admit_circuit(target, connection, &ipv4(4), guest),
    ];
    assert_eq!(
        held.map(|permit| permit.is_some()),
        [true, true, false, true]
    );
}
