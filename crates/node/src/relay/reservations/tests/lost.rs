// SPDX-License-Identifier: AGPL-3.0-only
//! What happens when a reservation ends: its bulk places are free at once, another relay is
//! asked at the next tick, and the same relay only after its pause.

use super::*;

/// The pause of a relay, in seconds.
const PAUSE: u64 = 300;

/// A node that wants one reservation and has two relays: the first one is asked.
fn asked_the_first_of_two(relay: PeerId) -> (Node, [ConnectionId; 2], ListenerId) {
    let mut node = Node::wanting(1);
    let first = node.dials(relay, &ipv4(1));
    let second = node.dials(id(), &ipv4(2));
    let (asked, listener) = node.asks_one().unwrap();
    assert_eq!(asked, first);
    (node, [first, second], listener)
}

/// With an error or without one, before the relay answered or long after.
#[test]
fn a_relay_listener_that_ends_frees_its_places_at_once_and_another_relay_is_asked() {
    for refused in [true, false] {
        for after in [0, 11 * 60] {
            let (mut node, [first, second], listener) = asked_the_first_of_two(id());
            node.later(after);

            node.relays.listener_closed(listener, refused, node.now);

            assert_eq!(node.bulk.held_on(first), 0, "refused: {refused}");
            assert_eq!(node.relays.held(), 0);
            assert_eq!(node.asks(), [second], "refused: {refused}");
        }
    }
}

#[test]
fn a_connection_that_ends_frees_the_places_of_its_reservation_and_another_relay_is_asked() {
    let (mut node, [first, second], _) = asked_the_first_of_two(id());

    node.relays.closed(first);

    assert_eq!(node.bulk.held_on(first), 0);
    assert_eq!(node.asks(), [second]);
}

/// The library keeps an unanswered request for 60 s, so a late answer to it could end a
/// newer reservation on the same connection.
#[test]
fn a_connection_is_asked_again_five_minutes_after_its_listener_ended_and_not_sooner() {
    for refused in [true, false] {
        let mut node = Node::wanting(3);
        let relay = node.dials(id(), &ipv4(1));
        let (_, listener) = node.asks_one().unwrap();
        node.relays.listener_closed(listener, refused, node.now);
        assert_eq!(node.ask(), None, "refused: {refused}");
        node.later(PAUSE - 1);
        assert_eq!(node.ask(), None, "refused: {refused}");

        node.later(1);

        assert_eq!(node.asks(), [relay], "refused: {refused}");
    }
}

#[test]
fn a_relay_that_refused_keeps_its_pause_on_a_new_connection() {
    let relay = id();
    let mut node = Node::wanting(3);
    let first = node.dials(relay, &ipv4(1));
    let (_, listener) = node.asks_one().unwrap();
    node.relays.listener_closed(listener, true, node.now);
    node.relays.closed(first);
    let second = node.dials(relay, &ipv4(1));
    node.later(PAUSE - 1);
    assert_eq!(node.ask(), None);

    node.later(1);

    assert_eq!(node.asks(), [second]);
}

/// A connection that ends closes the listener too, and the swarm reports the two in either
/// order.
#[test]
fn a_reservation_lost_with_its_connection_is_asked_for_again_on_a_new_one_with_no_pause() {
    for listener_first in [true, false] {
        let relay = id();
        let mut node = Node::wanting(3);
        let first = node.dials(relay, &ipv4(1));
        let (_, listener) = node.asks_one().unwrap();
        if listener_first {
            node.relays.listener_closed(listener, false, node.now);
            node.relays.closed(first);
        } else {
            node.relays.closed(first);
            node.relays.listener_closed(listener, false, node.now);
        }

        let second = node.dials(relay, &ipv4(1));

        assert_eq!(node.asks(), [second], "listener first: {listener_first}");
    }
}

#[test]
fn a_connection_never_has_two_relay_listeners() {
    let mut node = Node::wanting(3);
    let relay = node.dials(id(), &ipv4(1));
    let ask = node.ask().unwrap();
    assert_eq!(node.ask(), None, "asked, and the swarm has not started it");
    node.relays.listening(ask.connection, ListenerId::next());

    for _ in 0..10 {
        node.later(PAUSE);
        // The peer says again and again what it speaks.
        node.relays.offers_relay(relay);
        assert_eq!(node.ask(), None);
    }
}

#[test]
fn the_end_of_a_listener_that_is_no_relay_listener_changes_nothing() {
    let (mut node, [first, second], _) = asked_the_first_of_two(id());

    node.relays
        .listener_closed(ListenerId::next(), true, node.now);

    assert_eq!(node.ask(), None);
    assert_eq!(node.bulk.held_on(first), 2);
    node.relays.closed(first);
    assert_eq!(node.asks(), [second]);
}
