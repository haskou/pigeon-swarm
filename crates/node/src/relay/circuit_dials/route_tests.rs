// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the addresses of a peer behind a relay, and of one that has several.

use super::*;

fn id() -> PeerId {
    PeerId::random()
}

fn behind(relay: PeerId, peer: PeerId) -> Multiaddr {
    format!("/ip4/203.0.114.7/udp/4001/quic-v1/p2p/{relay}/p2p-circuit/p2p/{peer}")
        .parse()
        .unwrap()
}

/// The connections of the circuits that are due at `now`, with a place on every relay.
fn circuits(dials: &mut CircuitDials<()>, now: Instant) -> Vec<ConnectionId> {
    let due = dials.due(now, |_| false, |_| Way::Place(()));
    due.into_iter()
        .filter_map(|dial| match dial {
            CircuitDial::Circuit(dial) => Some(dial.connection()),
            CircuitDial::Relay(_) => None,
        })
        .collect()
}

#[test]
fn a_peer_that_is_named_behind_two_relays_has_one_circuit_at_a_time() {
    let (peer, now) = (id(), Instant::now());
    let mut dials = CircuitDials::new(&[behind(id(), peer), behind(id(), peer)]);
    let first = circuits(&mut dials, now);
    assert_eq!(first.len(), 1);
    assert_eq!(circuits(&mut dials, now), []);

    dials.ended(first[0], false, now);

    assert_eq!(
        circuits(&mut dials, now).len(),
        1,
        "through the other relay"
    );
}

/// The relay may still answer on the stream of the failed one.
#[test]
fn a_route_whose_dial_failed_has_no_other_circuit_until_its_stream_is_over() {
    let now = Instant::now();
    let mut dials = CircuitDials::new(&[behind(id(), id())]);
    let first = circuits(&mut dials, now);

    dials.failed(first[0], true, now);

    let in_a = |seconds| now + Duration::from_secs(seconds);
    assert_eq!(circuits(&mut dials, in_a(59)), []);
    let second = circuits(&mut dials, in_a(60));
    assert_eq!(second.len(), 1, "a direct connection makes no pause");
    dials.failed(second[0], false, in_a(60));
    assert_eq!(circuits(&mut dials, in_a(659)), [], "ten minutes");
    assert_eq!(circuits(&mut dials, in_a(660)).len(), 1);
}

#[test]
fn two_peers_behind_one_relay_have_a_circuit_each() {
    let (relay, now) = (id(), Instant::now());
    let mut dials = CircuitDials::new(&[behind(relay, id()), behind(relay, id())]);

    let open = circuits(&mut dials, now);
    assert_eq!(open.len(), 2);

    dials.not_started(open[1]);
    assert_eq!(circuits(&mut dials, now).len(), 1);
}

#[test]
fn only_an_address_that_ends_in_a_relay_a_circuit_and_a_peer_is_counted() {
    let whole = behind(id(), id());
    let longer = whole.clone().with(Protocol::Tcp(1));
    let two_peers = whole.clone().with(Protocol::P2p(id()));
    let direct = "/ip4/203.0.114.7/tcp/4001".parse().unwrap();

    let dials = CircuitDials::<()>::new(&[whole, longer, two_peers, direct]);

    assert_eq!(dials.count(), 1);
}
