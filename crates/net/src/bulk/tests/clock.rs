// SPDX-License-Identifier: AGPL-3.0-only
//! The stall timeout: what ends a stream, what moves its end, and that a stream
//! that ended leaves its places.

use std::io;

use libp2p::futures::{AsyncReadExt as _, AsyncWriteExt as _};

use super::{
    LATE, MILLISECOND, SECOND, STALL, just_before,
    network::{Network, Read, Setup, send},
};

#[tokio::test(start_paused = true)]
async fn a_waiting_stream_ends_after_the_stall_timeout_without_a_byte() {
    let mut network = Network::connect(&Setup::new(1, 8, 2), &[Setup::sender(2)]).await;
    let _first = network.open_one(0).await;
    let first_accepted = network.take_accepted();
    let mut waiting = network.open_one(0).await;
    assert_eq!(first_accepted.len(), 1);
    assert_eq!(network.take_accepted().len(), 0, "accepted without a place");

    // The first stream finishes a unit on the way, so its end is a later one.
    network.advance(STALL / 2).await;
    first_accepted[0].progress();
    network.advance(just_before(STALL / 2)).await;
    assert_eq!(network.read(&mut waiting).await, Read::Open);
    network.advance(MILLISECOND).await;
    assert_eq!(network.read(&mut waiting).await, Read::Ended);
    assert_eq!(network.held(0), 1);

    // The stream that ended is out of the line: the free place stays free.
    drop(first_accepted);
    network.settle().await;
    assert_eq!(network.take_accepted().len(), 0, "an ended stream");
    assert_eq!(network.held(0), 0);
    assert_eq!(network.closed(), 0);
}

#[tokio::test(start_paused = true)]
async fn an_accepted_stream_ends_after_the_stall_timeout_though_its_consumer_never_polls_it() {
    let senders = [Setup::sender(1), Setup::sender(1)];
    let mut network = Network::connect(&Setup::new(1, 1, 1), &senders).await;
    let mut stuck = network.open_one(0).await;
    let mut consumer = network.take_accepted().pop().expect("an accepted stream");
    network.advance(STALL / 2).await;
    let _other = network.open_one(1).await;
    network.advance(just_before(STALL / 2)).await;
    let too_early = network.take_accepted().len();
    assert_eq!(network.read(&mut stuck).await, Read::Open);

    network.advance(MILLISECOND).await;
    assert_eq!(network.read(&mut stuck).await, Read::Ended);
    // The other connection waited for that place and has it now.
    assert_eq!(too_early, 0, "accepted without a place");
    let accepted = network.take_accepted();
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].connection_id(), network.connection_of(1));
    assert_eq!((network.held(0), network.held(1)), (0, 1));
    assert_eq!(network.held_in_all(), 1);

    let read = network.drive(consumer.read(&mut [0; 1])).await;
    let read = read.expect("a read that ends").unwrap_err();
    assert_eq!(read.kind(), io::ErrorKind::TimedOut);
    let write = network.drive(consumer.write(b"late")).await;
    let write = write.expect("a write that ends").unwrap_err();
    assert_eq!(write.kind(), io::ErrorKind::TimedOut);
    // The late drop of the consumer gives no place back a second time.
    drop(consumer);
    network.settle().await;
    assert_eq!(network.held_in_all(), 1);
    assert_eq!(network.closed(), 0);
}

#[tokio::test(start_paused = true)]
async fn bytes_without_a_finished_unit_do_not_move_the_end() {
    let mut network = Network::connect(&Setup::new(1, 1, 1), &[Setup::sender(1)]).await;
    let mut sender = network.open_one(0).await;
    let mut accepted = network.take_accepted().pop().expect("an accepted stream");
    // One byte each way, one second before the end.
    network.advance(LATE).await;
    let sent = network.drive(send(&mut sender, b"r")).await;
    sent.expect("room in the window").unwrap();
    assert_eq!(network.read(&mut accepted).await, Read::Byte(b'r'));
    let sent = network.drive(send(&mut accepted, b"a")).await;
    sent.expect("room in the window").unwrap();
    assert_eq!(network.read(&mut sender).await, Read::Byte(b'a'));

    network.advance(just_before(SECOND)).await;
    assert_eq!(network.read(&mut sender).await, Read::Open);
    network.advance(MILLISECOND).await;
    assert_eq!(network.read(&mut sender).await, Read::Ended);
}

#[tokio::test(start_paused = true)]
async fn a_finished_unit_moves_the_end_by_one_whole_timeout() {
    let mut network = Network::connect(&Setup::new(1, 1, 1), &[Setup::sender(1)]).await;
    let mut sender = network.open_one(0).await;
    let accepted = network.take_accepted().pop().expect("an accepted stream");
    network.advance(LATE).await;
    accepted.progress();
    network.settle().await;

    // From here to the new end is one whole timeout.
    network.advance(LATE).await;
    assert_eq!(network.read(&mut sender).await, Read::Open);
    network.advance(just_before(SECOND)).await;
    assert_eq!(network.read(&mut sender).await, Read::Open);
    network.advance(MILLISECOND).await;
    assert_eq!(network.read(&mut sender).await, Read::Ended);
}

#[tokio::test(start_paused = true)]
async fn the_end_of_a_connection_gives_its_places_back_while_a_consumer_holds_the_stream() {
    let senders = [Setup::sender(1), Setup::sender(1)];
    let mut network = Network::connect(&Setup::new(1, 1, 1), &senders).await;
    let _opened = network.open_one(0).await;
    let consumer = network.take_accepted();
    assert_eq!(consumer.len(), 1);
    assert_eq!((network.held(0), network.held_in_all()), (1, 1));
    let _other = network.open_one(1).await;
    assert_eq!(network.take_accepted().len(), 0, "accepted without a place");

    network.disconnect(0).await;
    assert_eq!(network.held(0), 0);
    let accepted = network.take_accepted();
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].connection_id(), network.connection_of(1));
    drop(accepted);
    network.settle().await;
    assert_eq!(network.held_in_all(), 0);
    drop(consumer);
}
