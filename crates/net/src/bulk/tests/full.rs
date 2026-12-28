// SPDX-License-Identifier: AGPL-3.0-only
//! A protocol whose streams never wait: one without a place comes at once, to be
//! refused, and holds nothing back from the others. And the connections that stay open
//! while nothing runs on them.

use libp2p::swarm::ConnectionHandler as _;

use super::{
    MILLISECOND, PROTOCOL, STALL,
    bench::{Bench, Made},
    just_before, limits,
    network::{Network, Read, Setup, send},
};

#[tokio::test(start_paused = true)]
async fn a_stream_over_the_places_of_its_connection_comes_at_once_and_holds_none() {
    let receiver = Setup::new(2, 512, 8).telling_when_full();
    let mut network = Network::connect(&receiver, &[Setup::sender(8)]).await;
    network.open(0, 2).await;
    let accepted = network.take_accepted();
    assert_eq!((accepted.len(), network.take_full().len()), (2, 0));

    let mut refused = network.open_one(0).await;

    let mut full = network.take_full();
    assert_eq!((network.take_accepted().len(), full.len()), (0, 1));
    assert_eq!((network.held(0), network.held_in_all()), (2, 2));
    let sent = network.drive(send(&mut full[0], b"4")).await;
    sent.expect("room in the window").unwrap();
    assert_eq!(network.read(&mut refused).await, Read::Byte(b'4'));
    // Its end frees no place, and the end of an accepted one does.
    drop(full);
    network.settle().await;
    assert_eq!(network.held(0), 2);
    drop(accepted);
    network.settle().await;
    let _opened = network.open_one(0).await;
    assert_eq!(network.take_accepted().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_stream_over_the_places_of_the_instance_comes_at_once_too() {
    let receiver = Setup::new(2, 2, 2).telling_when_full();
    let senders = [Setup::sender(2), Setup::sender(2)];
    let mut network = Network::connect(&receiver, &senders).await;
    network.open(0, 2).await;
    let _accepted = network.take_accepted();

    let _refused = network.open_one(1).await;

    assert_eq!(network.take_accepted().len(), 0);
    let full = network.take_full();
    assert_eq!(full.len(), 1);
    assert_eq!(full[0].connection_id(), network.connection_of(1));
    assert_eq!((network.held(1), network.held_in_all()), (0, 2));
}

#[tokio::test(start_paused = true)]
async fn a_stream_without_a_place_ends_after_the_stall_timeout_like_every_other() {
    let receiver = Setup::new(1, 512, 2).telling_when_full();
    let mut network = Network::connect(&receiver, &[Setup::sender(2)]).await;
    network.open(0, 1).await;
    let mut refused = network.open_one(0).await;
    let _streams = (network.take_accepted(), network.take_full());

    network.advance(just_before(STALL)).await;
    assert_eq!(network.read(&mut refused).await, Read::Open);
    network.advance(MILLISECOND).await;
    assert_eq!(network.read(&mut refused).await, Read::Ended);
}

#[tokio::test(start_paused = true)]
async fn only_a_protocol_that_was_named_never_waits() {
    let mut network = Network::connect(&Setup::new(1, 512, 2), &[Setup::sender(2)]).await;
    network.open(0, 2).await;
    assert_eq!(network.take_accepted().len(), 1);
    assert_eq!(network.take_full().len(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_connection_stays_open_from_the_moment_its_owner_says_so_until_it_says_no_more() {
    let direct = || "/ip4/192.0.2.1/tcp/4001".parse().unwrap();
    let mut bench = Bench::new(limits(1, 512, 4), &Made::Inbound(direct(), direct()));
    assert!(!bench.handler().connection_keep_alive());
    for keep in [true, false] {
        bench.keep_open(keep);
        assert_eq!(bench.handler().connection_keep_alive(), keep);
    }
    assert_eq!(bench.offered()[0], PROTOCOL);
}
