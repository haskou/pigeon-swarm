// SPDX-License-Identifier: AGPL-3.0-only
//! The places that a node gives to the streams of a relay: a bulk stream cannot take them,
//! they come together or not at all, and they are free the moment they are given back.

use libp2p::{Multiaddr, PeerId, core::Endpoint, multiaddr::Protocol};

use super::{
    super::OpenFailure,
    bench::{Asked, Bench, Made},
    limits,
    network::{Network, Setup},
};

/// A receiver with room for eight streams, so that only the count of the sender refuses,
/// and a sender with four places.
async fn four_places() -> Network {
    Network::connect(&Setup::new(8, 512, 8), &[Setup::sender(4)]).await
}

/// Asks for `count` streams: how many opened, and how many had no place.
async fn opens(network: &mut Network, count: usize) -> (usize, usize) {
    network.open(0, count).await;
    let failures = network.take_failures(0);
    assert!(
        failures
            .iter()
            .all(|failure| *failure == OpenFailure::ConnectionFull),
        "{failures:?}"
    );
    (network.take_accepted().len(), failures.len())
}

#[tokio::test(start_paused = true)]
async fn the_places_of_a_relay_are_missing_for_bulk_streams_until_they_are_given_back() {
    for (places, left) in [(1, 3), (2, 2), (4, 0)] {
        let mut network = four_places().await;
        let taken = network.take_for_relay(0, places);
        assert!(taken.is_some(), "{places} of four free places");

        network.open(0, 4).await;
        let held = network.take_opened(0);
        assert_eq!(held.len(), left, "streams beside {places} places");
        assert_eq!(network.take_failures(0).len(), places);
        assert_eq!(network.take_accepted().len(), left);

        // No clock moved: nothing waits for a stall timeout.
        drop(taken);
        assert_eq!(opens(&mut network, 5).await, (places, 5 - places));
        assert_eq!(network.closed(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_relay_gets_all_the_places_it_asks_for_or_none() {
    let mut network = four_places().await;
    network.open(0, 3).await;
    let _held = network.take_opened(0);

    assert!(
        network.take_for_relay(0, 2).is_none(),
        "two places where one is free"
    );
    let one = network.take_for_relay(0, 1);
    assert!(one.is_some(), "the refusal took the free place");
    assert!(network.take_for_relay(0, 1).is_none(), "a fifth place");
    network.open(0, 1).await;
    assert_eq!(network.take_failures(0), [OpenFailure::ConnectionFull]);
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_ended_has_no_place_for_a_relay() {
    let mut network = four_places().await;
    assert!(network.take_for_relay(0, 1).is_some());

    network.disconnect(0).await;

    assert!(network.take_for_relay(0, 1).is_none());
}

#[test]
fn a_relayed_connection_has_no_place_for_a_relay() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let _entered = runtime.enter();
    let relay = PeerId::random();
    let direct: Multiaddr = "/ip4/192.0.2.1/tcp/4001".parse().unwrap();
    let circuit = direct
        .clone()
        .with(Protocol::P2p(relay))
        .with(Protocol::P2pCircuit);
    let bench = |address| {
        Bench::new(
            limits(4, 512, 4),
            &Made::Outbound(address, Endpoint::Dialer),
        )
    };

    let mut plain = bench(direct);
    assert_eq!(plain.open(), [Asked::ForAStream]);
    assert!(plain.take_for_relay(2).is_some(), "a direct connection");
    let relayed = bench(circuit.with(Protocol::P2p(PeerId::random())));
    assert!(relayed.take_for_relay(1).is_none(), "a relay over a relay");
}
