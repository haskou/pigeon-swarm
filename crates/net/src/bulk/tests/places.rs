// SPDX-License-Identifier: AGPL-3.0-only
//! The places of a connection and of the whole receiver: who is accepted, who
//! waits and in which order.

use std::{cell::Cell, collections::VecDeque, io, pin::pin};

use libp2p::futures::{
    AsyncReadExt as _, AsyncWriteExt as _,
    future::{join, join_all},
};

use super::{
    super::{BulkStream, OpenFailure},
    network::{Network, Read, Setup, answer, ask, send},
};

/// The most bytes that an unread stream takes from its sender.
const WINDOW: usize = 256 * 1024;

/// A body that no other stream of a flood has.
fn body(stream: usize) -> Vec<u8> {
    format!("the body of stream {stream};")
        .into_bytes()
        .repeat(40)
}

/// Serves the opened streams one after the other while each sends its own body,
/// and checks that each gets its own answer. At every moment `most` streams are
/// accepted and unfinished, or all that are left.
async fn serve_flood(network: &mut Network, opened: Vec<BulkStream>, most: usize) {
    let streams = opened.len();
    let requests = opened.into_iter().enumerate();
    let mut requests = pin!(join_all(
        requests.map(|(stream, opened)| ask(opened, body(stream)))
    ));
    let mut accepted = VecDeque::new();
    for served in 0..streams {
        // Every request is sent as far as it gets; not all have an answer yet.
        assert!(network.drive(requests.as_mut()).await.is_none());
        accepted.extend(network.take_accepted());
        assert_eq!(
            accepted.len(),
            most.min(streams - served),
            "accepted streams after {served} served ones"
        );
        assert_eq!(network.held_in_all(), accepted.len());
        let next = accepted.pop_front().expect("an accepted stream");
        let answered = network.drive(answer(next)).await;
        answered.expect("a whole request").expect("no reset");
    }
    let answers = network.drive(requests).await.expect("every answer");
    for (stream, answer) in answers.into_iter().enumerate() {
        assert_eq!(answer.expect("no reset"), body(stream));
    }
    assert_eq!(network.held_in_all(), 0);
    assert_eq!(network.closed(), 0, "a connection ended");
}

#[tokio::test(start_paused = true)]
async fn sixty_four_streams_on_one_connection_are_all_served_four_at_a_time() {
    // The transport limit of both ends is raised to the one of 64 streams.
    let mut network = Network::connect(&Setup::new(4, 512, 64), &[Setup::sender(64)]).await;
    network.open(0, 64).await;
    let opened = network.take_opened(0);
    assert_eq!(opened.len(), 64);
    serve_flood(&mut network, opened, 4).await;
}

#[tokio::test(start_paused = true)]
async fn sixteen_connections_with_four_streams_each_are_all_served_at_the_node_limits() {
    let mut network = Network::connect(&Setup::new(4, 512, 4), &vec![Setup::sender(4); 16]).await;
    let mut opened = Vec::new();
    for sender in 0..16 {
        network.open(sender, 4).await;
        opened.extend(network.take_opened(sender));
    }
    assert_eq!(opened.len(), 64);
    assert_eq!(network.held_in_all(), 64);
    for sender in 0..16 {
        assert_eq!(network.held(sender), 4, "sender {sender}");
    }
    serve_flood(&mut network, opened, 64).await;
}

#[tokio::test(start_paused = true)]
async fn the_sender_refuses_a_fifth_stream_and_the_connection_stays_open() {
    // The receiver has room for eight, so only the sender's count refuses.
    let mut network = Network::connect(&Setup::new(8, 512, 8), &[Setup::sender(4)]).await;
    network.open(0, 5).await;
    assert_eq!(network.take_opened(0).len(), 4);
    assert_eq!(network.take_failures(0), [OpenFailure::ConnectionFull]);
    assert_eq!(network.take_accepted().len(), 4, "a fifth stream was sent");
    assert_eq!(network.closed(), 0);
}

/// Writes all of `bytes` and ends the stream, counting what the stream took.
async fn send_counted(stream: &mut BulkStream, bytes: &[u8], sent: &Cell<usize>) -> io::Result<()> {
    while sent.get() < bytes.len() {
        let taken = stream.write(&bytes[sent.get()..]).await?;
        sent.set(sent.get() + taken);
    }
    stream.close().await
}

#[tokio::test(start_paused = true)]
async fn a_fifth_stream_of_a_careless_sender_waits_unread_and_is_served_when_a_place_is_free() {
    let mut network = Network::connect(&Setup::new(4, 512, 8), &[Setup::sender(8)]).await;
    network.open(0, 4).await;
    let mut accepted = network.take_accepted();
    let mut fifth = network.open_one(0).await;
    let mut sixth = network.open_one(0).await;
    assert_eq!(accepted.len(), 4);
    assert_eq!(network.take_accepted().len(), 0, "accepted without a place");
    assert_eq!(network.held(0), 4);

    // Nobody reads the fifth stream: its sender stops at one window.
    let long = body(5).repeat(400);
    assert!(long.len() > WINDOW);
    let sent = Cell::new(0);
    let mut sending = pin!(send_counted(&mut fifth, &long, &sent));
    assert!(network.drive(sending.as_mut()).await.is_none());
    assert!(sent.get() <= WINDOW, "{} bytes were taken", sent.get());
    let sixth_sent = network.drive(send(&mut sixth, b"6")).await;
    sixth_sent.expect("room in the window").unwrap();

    // One place is free: the stream that waited longest gets it, whole.
    drop(accepted.pop());
    network.settle().await;
    let mut next = network.take_accepted();
    assert_eq!(next.len(), 1);
    let mut received = Vec::new();
    let both = join(sending, next[0].read_to_end(&mut received));
    let (sending, reading) = network.drive(both).await.expect("the whole body");
    sending.unwrap();
    reading.unwrap();
    assert!(received == long, "the body changed while it waited");
    assert_eq!(network.closed(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_stream_waits_while_the_instance_is_full_and_is_served_when_another_connection_ends_one()
{
    let senders = [Setup::sender(2), Setup::sender(2)];
    let mut network = Network::connect(&Setup::new(2, 2, 2), &senders).await;
    network.open(0, 2).await;
    let mut accepted = network.take_accepted();
    let mut waiting = network.open_one(1).await;
    assert_eq!(accepted.len(), 2);
    assert_eq!(network.take_accepted().len(), 0, "accepted without a place");
    assert_eq!(network.held_in_all(), 2);

    drop(accepted.pop());
    network.settle().await;
    let mut next = network.take_accepted();
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].connection_id(), network.connection_of(1));
    assert_eq!(network.held_in_all(), 2);
    let sent = network.drive(send(&mut waiting, b"w")).await;
    sent.expect("room in the window").unwrap();
    assert_eq!(network.read(&mut next[0]).await, Read::Byte(b'w'));
}

#[tokio::test(start_paused = true)]
async fn a_waiting_connection_comes_before_the_next_stream_of_a_full_one() {
    let senders = [Setup::sender(3), Setup::sender(3)];
    let mut network = Network::connect(&Setup::new(2, 2, 3), &senders).await;
    // The third stream of the first connection arrives before the stream of the
    // second one, and has no place on its own connection.
    network.open(0, 3).await;
    network.open(1, 1).await;
    let mut order = Vec::new();
    let mut accepted = VecDeque::new();
    for _ in 0..4 {
        accepted.extend(network.take_accepted());
        let oldest: BulkStream = accepted.pop_front().expect("an accepted stream");
        order.push(oldest.connection_id());
        drop(oldest);
        network.settle().await;
    }
    let (full, waiting) = (network.connection_of(0), network.connection_of(1));
    assert_eq!(order, [full, full, waiting, full]);
}

#[tokio::test(start_paused = true)]
async fn a_stream_that_its_owner_drops_gives_its_places_back() {
    let mut network = Network::connect(&Setup::new(1, 1, 2), &[Setup::sender(2)]).await;
    for _ in 0..2 {
        let _opened = network.open_one(0).await;
        assert_eq!((network.held(0), network.held_in_all()), (1, 1));
        let accepted = network.take_accepted();
        assert_eq!(accepted.len(), 1);
        drop(accepted);
        network.settle().await;
        assert_eq!((network.held(0), network.held_in_all()), (0, 0));
    }
}
