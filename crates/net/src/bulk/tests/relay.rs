// SPDX-License-Identifier: AGPL-3.0-only
//! No bulk stream runs over a circuit relay. The two ends of a relayed
//! connection see the circuit in different addresses: the end that was dialed
//! in its own address, the end that dialed in the address it dialed.

use libp2p::{Multiaddr, PeerId, core::Endpoint, multiaddr::Protocol};

use super::{
    super::OpenFailure,
    OTHER_PROTOCOL, PROTOCOL,
    bench::{Asked, Bench, Made},
    limits,
};

const ROLES: [Endpoint; 2] = [Endpoint::Dialer, Endpoint::Listener];

fn address(text: &str) -> Multiaddr {
    text.parse().unwrap()
}

/// The address of a circuit through a relay, up to the circuit.
fn circuit() -> Multiaddr {
    address("/ip4/192.0.2.1/tcp/4001")
        .with(Protocol::P2p(PeerId::random()))
        .with(Protocol::P2pCircuit)
}

/// A connection that came through a relay: the remote address has no circuit.
fn came_through_a_relay() -> Made {
    let remote = Multiaddr::empty().with(Protocol::P2p(PeerId::random()));
    Made::Inbound(circuit(), remote)
}

/// A connection that we dialed through a relay.
fn dialed_through_a_relay(role: Endpoint) -> Made {
    Made::Outbound(circuit().with(Protocol::P2p(PeerId::random())), role)
}

/// The end of `made`, with one outbound place.
fn bench(made: &Made) -> Bench {
    Bench::new(limits(1, 512, 4), made)
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_came_through_a_relay_offers_nothing() {
    let offered = bench(&came_through_a_relay()).offered();
    assert!(offered.is_empty(), "offered {offered:?}");
}

#[tokio::test(start_paused = true)]
async fn a_connection_dialed_through_a_relay_offers_nothing_for_either_role() {
    for role in ROLES {
        let offered = bench(&dialed_through_a_relay(role)).offered();
        assert!(offered.is_empty(), "{role:?} offered {offered:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_open_over_a_relay_is_refused_and_asks_for_nothing() {
    let connections = [
        came_through_a_relay(),
        dialed_through_a_relay(Endpoint::Dialer),
        dialed_through_a_relay(Endpoint::Listener),
    ];
    for made in connections {
        let mut bench = bench(&made);
        // The second refusal is the same one: the first took no place.
        for _ in 0..2 {
            let refused = [Asked::Failed(OpenFailure::Relayed)];
            assert_eq!(bench.open(), refused, "{made:?}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_direct_connection_offers_the_protocols_for_either_role() {
    let peer = PeerId::random();
    for direct in ["/ip4/192.0.2.1/tcp/4001", "/ip4/192.0.2.1/udp/4001/quic-v1"].map(address) {
        let dialed = direct.clone().with(Protocol::P2p(peer));
        let connections = [
            Made::Inbound(direct.clone(), direct),
            Made::Outbound(dialed.clone(), Endpoint::Dialer),
            Made::Outbound(dialed, Endpoint::Listener),
        ];
        for made in connections {
            let mut bench = bench(&made);
            assert_eq!(bench.offered(), [PROTOCOL, OTHER_PROTOCOL], "{made:?}");
            assert_eq!(bench.open(), [Asked::ForAStream], "{made:?}");
        }
    }
}
