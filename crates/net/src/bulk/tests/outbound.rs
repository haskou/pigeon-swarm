// SPDX-License-Identifier: AGPL-3.0-only
//! The outbound places: a stream that the other end may still hold keeps its
//! place, so that a sender never reaches the transport stream limit.

use std::io;

use libp2p::{core::Endpoint, futures::AsyncWriteExt as _, swarm::StreamUpgradeError};

use super::{
    super::{BulkStream, OpenFailure},
    MILLISECOND, OTHER_PROTOCOL, SECOND, STALL,
    bench::{Asked, Bench, Made},
    just_before, limits,
    network::{Network, Read, Setup, send},
};

/// A receiver with room for four streams and a sender with one place.
async fn one_place() -> Network {
    Network::connect(&Setup::new(4, 512, 4), &[Setup::new(1, 512, 4)]).await
}

/// The sender asks for a stream and is refused by its own count.
async fn assert_full(network: &mut Network) {
    network.open(0, 1).await;
    assert_eq!(network.take_failures(0), [OpenFailure::ConnectionFull]);
    assert_eq!(network.take_opened(0).len(), 0);
}

/// `stream` is dropped ten seconds after it was opened: its place is taken for
/// one whole stall timeout from then on, to the millisecond.
async fn assert_keeps_its_place(network: &mut Network, stream: BulkStream) {
    network.advance(10 * SECOND).await;
    drop(stream);
    network.settle().await;
    assert_full(network).await;
    network.advance(just_before(STALL)).await;
    assert_full(network).await;
    network.advance(MILLISECOND).await;
    let _next = network.open_one(0).await;
    assert_eq!(network.closed(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_stream_dropped_before_an_answer_keeps_its_place_for_the_stall_timeout() {
    let mut network = one_place().await;
    let unanswered = network.open_one(0).await;
    assert_keeps_its_place(&mut network, unanswered).await;

    // The end of a stream without a byte is no answer.
    let mut network = one_place().await;
    let mut ended = network.open_one(0).await;
    let mut accepted = network.take_accepted().pop().expect("an accepted stream");
    let closed = network.drive(accepted.close()).await;
    closed.expect("a close that ends").unwrap();
    assert_eq!(network.read(&mut ended).await, Read::Ended);
    assert_keeps_its_place(&mut network, ended).await;
}

#[tokio::test(start_paused = true)]
async fn a_stream_dropped_after_an_answer_gives_its_place_back_at_once() {
    let mut network = one_place().await;
    let mut opened = network.open_one(0).await;
    let mut accepted = network.take_accepted().pop().expect("an accepted stream");
    let sent = network.drive(send(&mut accepted, b"a")).await;
    sent.expect("room in the window").unwrap();
    assert_eq!(network.read(&mut opened).await, Read::Byte(b'a'));
    // Answered, but alive: the place is taken.
    assert_full(&mut network).await;
    drop(opened);
    network.settle().await;
    let _next = network.open_one(0).await;
}

#[tokio::test(start_paused = true)]
async fn an_unsupported_protocol_gives_the_place_back_and_a_timeout_keeps_it() {
    let other = Setup::new(4, 512, 4).serving(OTHER_PROTOCOL);
    let mut network = Network::connect(&other, &[Setup::new(1, 512, 4)]).await;
    for _ in 0..2 {
        network.open(0, 1).await;
        assert_eq!(network.take_failures(0), [OpenFailure::Unsupported]);
    }

    let errors = [
        (StreamUpgradeError::Timeout, OpenFailure::TimedOut),
        (
            StreamUpgradeError::Io(io::ErrorKind::ConnectionReset.into()),
            OpenFailure::Failed,
        ),
    ];
    let direct = Made::Outbound("/memory/1".parse().unwrap(), Endpoint::Dialer);
    let full = [Asked::Failed(OpenFailure::ConnectionFull)];
    for (error, failure) in errors {
        let mut bench = Bench::new(limits(1, 512, 4), &direct);
        assert_eq!(bench.open(), [Asked::ForAStream]);
        assert_eq!(bench.fail(error), [Asked::Failed(failure)]);
        assert_eq!(bench.open(), full, "{failure:?}");
        tokio::time::advance(just_before(STALL)).await;
        assert_eq!(bench.run(), []);
        assert_eq!(bench.open(), full, "{failure:?}");
        tokio::time::advance(MILLISECOND).await;
        assert_eq!(bench.run(), []);
        assert_eq!(bench.open(), [Asked::ForAStream], "{failure:?}");
    }
}
