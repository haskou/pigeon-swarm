// SPDX-License-Identifier: AGPL-3.0-only
//! A guest that asks on a new connection: it keeps its one place there, and its older
//! connection is named, so that the owner of the swarm closes it.

use super::*;

impl Relay {
    /// The connections that are to be closed since the last call.
    fn closes(&mut self) -> Vec<ConnectionId> {
        std::iter::from_fn(|| self.replaced.try_recv().ok()).collect()
    }
}

#[test]
fn a_guest_on_a_new_connection_keeps_its_one_place_and_the_older_connection_is_closed() {
    let mut relay = reservations(1);
    let (guest, other) = (PeerId::random(), PeerId::random());
    let first = relay.reserve(guest, &ipv4(1));
    let older = relay.asked_on[&guest];
    assert!(first.is_some());

    let second = relay.reserve(guest, &ipv4(2));

    assert!(second.is_some(), "the place is its own, at a full relay");
    assert_eq!(relay.closes(), [older]);
    assert!(relay.reserve(other, &ipv4(3)).is_none(), "one place in all");
    // The library drops the first permit when the older connection is closed.
    drop(first);
    assert!(
        relay.reserve(other, &ipv4(3)).is_none(),
        "the place is the one of the new connection"
    );
    drop(second);
    assert!(relay.reserve(other, &ipv4(3)).is_some(), "and is free once");
    assert_eq!(relay.closes(), []);
}

/// The older connection and its permit can outlive the move for a moment.
#[test]
fn a_guest_that_moves_twice_has_each_older_connection_closed_once() {
    let mut relay = reservations(32);
    let guest = PeerId::random();
    let mut permits = Vec::new();
    let mut connections = Vec::new();
    for host in 1..=3 {
        permits.push(relay.reserve(guest, &ipv4(host)));
        connections.push(relay.asked_on[&guest]);
    }

    assert!(permits.iter().all(Option::is_some));
    assert_eq!(relay.closes(), connections[..2]);
}

#[test]
fn a_guest_that_moves_leaves_the_places_of_its_old_source_and_needs_one_of_the_new() {
    let mut relay = reservations(8);
    let guest = PeerId::random();
    let first = relay.reserve(guest, &ipv4(1));
    let neighbour = relay.reserve(PeerId::random(), &ipv4(2));
    assert!(first.is_some() && neighbour.is_some());

    assert!(
        relay.reserve(guest, &ipv4(2)).is_none(),
        "the new source has its one place given away"
    );
    assert_eq!(relay.closes(), [], "the guest stays where it was");

    let moved = relay.reserve(guest, &ipv4(3));
    assert!(moved.is_some());
    drop(first);
    assert!(relay.reserve(PeerId::random(), &ipv4(1)).is_some());
}

#[test]
fn a_guest_that_moves_pays_the_rate_of_its_source() {
    let mut relay = Relay::new(DEFAULTS);
    let guest = PeerId::random();
    let mut held = Vec::new();
    let granted = (0..MANY)
        .filter(|_| {
            let permit = relay.reserve(guest, &ipv4(1));
            let granted = permit.is_some();
            held.extend(permit);
            granted
        })
        .count();

    assert_eq!(granted, 8);
    assert_eq!(relay.closes().len(), 7, "a refused request closes nothing");
}

#[test]
fn a_connection_that_lost_its_place_to_a_newer_one_renews_nothing() {
    let mut relay = reservations(32);
    let guest = PeerId::random();
    let first = relay.reserve(guest, &ipv4(1));
    let older = relay.asked_on[&guest];
    let second = relay.reserve(guest, &ipv4(1));
    assert!(first.is_some() && second.is_some());
    assert_eq!(relay.closes(), [older]);

    assert!(relay.renew(guest, &ipv4(1)).is_some());
    assert_eq!(relay.closes(), [], "a renewal closes nothing");
    relay.asked_on.insert(guest, older);

    assert!(relay.renew(guest, &ipv4(1)).is_none());
}

/// The forwarding between members reaches a guest on the connection that stays.
#[test]
fn a_guest_that_moved_is_shown_on_its_new_connection_only() {
    let reserved = GivenReservations::default();
    let mut relay = reservations(32);
    relay.admission = relay.admission.showing(reserved.clone());
    let (guest, other) = (PeerId::random(), PeerId::random());
    let [older, newer, third] = [1, 2, 3].map(ConnectionId::new_unchecked);
    let mut permits = vec![
        relay
            .admission
            .admit_reservation(guest, older, &ipv4(1), false),
        relay
            .admission
            .admit_reservation(other, third, &ipv4(3), false),
    ];
    assert_eq!(reserved.live(), [(older, guest), (third, other)]);

    permits.push(
        relay
            .admission
            .admit_reservation(guest, newer, &ipv4(2), false),
    );

    assert!(permits.iter().all(Option::is_some));
    assert_eq!(reserved.live(), [(third, other), (newer, guest)]);
}
