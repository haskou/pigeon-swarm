// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of what is remembered of a relay after its connection or its listener ended.

use super::*;
use crate::peer_cache::test_builders::{dialer, listener as came_in};

const ADDRESS: &str = "/ip4/203.7.0.1/tcp/4001";

fn id(connection: usize) -> ConnectionId {
    ConnectionId::new_unchecked(connection)
}

fn dials(relays: &mut Reservations<()>, connection: usize, relay: PeerId) {
    relays.opened(id(connection), relay, &dialer(ADDRESS.parse().unwrap()));
    relays.offers_relay(id(connection));
}

/// Asks the one relay that is due at `now`, and returns the listener of the request.
fn asks(relays: &mut Reservations<()>, now: Instant) -> Option<ListenerId> {
    let ask = relays.ask(now, |_| Some(()))?;
    let listener = ListenerId::next();
    relays.listening(ask.connection, listener);
    Some(listener)
}

/// A relay that closes the connection right after its refusal is not asked at once again.
#[test]
fn a_refusal_that_is_seen_after_the_end_of_its_connection_pauses_the_relay_too() {
    let (relay, now) = (PeerId::random(), Instant::now());
    let mut relays = Reservations::new(3, HashSet::new());
    dials(&mut relays, 1, relay);
    let listener = asks(&mut relays, now).unwrap();
    relays.closed(id(1));
    relays.listener_closed(listener, true, now);
    dials(&mut relays, 2, relay);

    assert_eq!(asks(&mut relays, now), None);
    assert!(asks(&mut relays, now + PAUSE_AFTER_A_REFUSAL).is_some());
}

#[test]
fn a_relay_that_refused_is_forgotten_when_another_one_refuses_after_its_pause() {
    let start = Instant::now();
    let mut relays = Reservations::new(3, HashSet::new());
    let mut refused_at = |connection, now| {
        dials(&mut relays, connection, PeerId::random());
        let listener = asks(&mut relays, now).unwrap();
        relays.listener_closed(listener, true, now);
        relays.closed(id(connection));
        relays.refused.len()
    };

    assert_eq!(refused_at(1, start), 1);
    assert_eq!(refused_at(2, start + PAUSE_AFTER_A_REFUSAL / 2), 2);
    assert_eq!(refused_at(3, start + PAUSE_AFTER_A_REFUSAL), 2);
}

/// The swarm is told to end it, or the library asks for it on another connection.
#[test]
fn a_connection_that_ends_names_the_listener_that_still_runs_on_it() {
    let now = Instant::now();
    let mut relays = Reservations::new(3, HashSet::new());
    dials(&mut relays, 1, PeerId::random());
    let listener = asks(&mut relays, now).unwrap();

    assert_eq!(relays.closed(id(2)), None, "another connection");
    assert_eq!(relays.closed(id(1)), Some(listener));
    relays.listener_closed(listener, false, now);
    assert_eq!(relays.closed(id(1)), None, "it ended");
}

#[test]
fn the_connection_to_a_relay_is_the_first_direct_one_whoever_opened_it() {
    let relay = PeerId::random();
    let address: Multiaddr = ADDRESS.parse().unwrap();
    let circuit = address
        .clone()
        .with(Protocol::P2p(PeerId::random()))
        .with(Protocol::P2pCircuit);
    let mut relays = Reservations::<()>::new(3, HashSet::new());
    relays.opened(id(1), relay, &dialer(circuit.clone()));
    let through_a_relay = ConnectedPoint::Listener {
        local_addr: circuit,
        send_back_addr: address.clone(),
    };
    relays.opened(id(2), relay, &through_a_relay);
    relays.opened(id(3), PeerId::random(), &dialer(address.clone()));
    assert_eq!(relays.connection_to(relay), None);

    relays.opened(id(4), relay, &came_in(address.clone()));
    relays.opened(id(5), relay, &dialer(address));
    assert_eq!(relays.connection_to(relay), Some(id(4)));

    relays.closed(id(4));
    assert_eq!(relays.connection_to(relay), Some(id(5)));
}
