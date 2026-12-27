// SPDX-License-Identifier: AGPL-3.0-only
//! What the owner sees: a stream that the handler took back, a stream in a log,
//! a refused limit, and nothing left of a connection that is gone.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Wake, Waker},
};

use libp2p::{
    PeerId,
    core::{Endpoint, transport::PortUse},
    futures::{AsyncReadExt as _, AsyncWriteExt as _},
    swarm::{ConnectionId, NetworkBehaviour as _},
};

use super::{
    super::{
        BulkBehaviour, BulkLimitsError,
        inbound::{Half, Waiters},
    },
    MILLISECOND, PROTOCOL, STALL, just_before, limits,
    network::{Network, Setup},
};

/// More than a sender may write before the other end reads.
const MORE_THAN_A_WINDOW: usize = 512 * 1024;

#[tokio::test(start_paused = true)]
async fn the_end_of_a_stream_wakes_the_tasks_that_wait_to_read_and_to_write() {
    let mut network = Network::connect(&Setup::new(1, 1, 1), &[Setup::sender(1)]).await;
    let _silent = network.open_one(0).await;
    let accepted = network.take_accepted().pop().expect("an accepted stream");
    let (mut reader, mut writer) = accepted.split();
    let reading = tokio::spawn(async move { reader.read(&mut [0; 1]).await });
    let writing = tokio::spawn(async move { writer.write_all(&vec![0; MORE_THAN_A_WINDOW]).await });
    network.settle().await;
    network.advance(just_before(STALL)).await;
    assert!(!reading.is_finished() && !writing.is_finished());

    network.advance(MILLISECOND).await;
    assert!(reading.is_finished(), "the reader sleeps for ever");
    assert!(writing.is_finished(), "the writer sleeps for ever");
    let read = reading.await.unwrap().unwrap_err();
    assert_eq!(read.kind(), io::ErrorKind::TimedOut);
    let written = writing.await.unwrap().unwrap_err();
    assert_eq!(written.kind(), io::ErrorKind::TimedOut);
}

/// Counts how often it is woken.
#[derive(Default)]
struct Count(AtomicUsize);

impl Wake for Count {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}

#[test]
fn waiters_that_go_wake_the_last_task_of_each_half_whatever_the_transport_does() {
    let (replaced, reader, writer) = (Arc::<Count>::default(), Arc::default(), Arc::default());
    let waker = |count: &Arc<Count>| Waker::from(Arc::clone(count));
    let mut waiters = Waiters::default();
    waiters.wait(Half::Read, &waker(&replaced));
    waiters.wait(Half::Read, &waker(&reader));
    waiters.wait(Half::Write, &waker(&writer));
    drop(waiters);
    let woken = [replaced, reader, writer].map(|count| count.0.load(Ordering::Acquire));
    assert_eq!(woken, [0, 1, 1]);
}

#[tokio::test(start_paused = true)]
async fn every_write_step_of_an_ended_stream_says_that_its_time_ran_out() {
    let mut network = Network::connect(&Setup::new(1, 1, 1), &[Setup::sender(1)]).await;
    let _opened = network.open_one(0).await;
    let mut accepted = network.take_accepted().pop().expect("an accepted stream");
    network.advance(STALL).await;
    let flushed = network.drive(accepted.flush()).await;
    let flushed = flushed.expect("a flush that ends").unwrap_err();
    assert_eq!(flushed.kind(), io::ErrorKind::TimedOut);
    let closed = network.drive(accepted.close()).await;
    let closed = closed.expect("a close that ends").unwrap_err();
    assert_eq!(closed.kind(), io::ErrorKind::TimedOut);
}

#[tokio::test(start_paused = true)]
async fn a_consumer_learns_that_the_connection_of_its_stream_ended() {
    let mut network = Network::connect(&Setup::new(1, 1, 1), &[Setup::sender(1)]).await;
    let _opened = network.open_one(0).await;
    let mut accepted = network.take_accepted().pop().expect("an accepted stream");
    network.disconnect(0).await;
    let read = network.drive(accepted.read(&mut [0; 1])).await;
    let read = read.expect("a read that ends").unwrap_err();
    assert_eq!(read.kind(), io::ErrorKind::ConnectionAborted);
}

#[tokio::test(start_paused = true)]
async fn connections_that_are_gone_leave_nothing_in_the_behaviour() {
    let mut behaviour = BulkBehaviour::new(vec![PROTOCOL], limits(4, 512, 4));
    let mut connect = |id| {
        behaviour
            .handle_established_outbound_connection(
                ConnectionId::new_unchecked(id),
                PeerId::random(),
                &"/memory/1".parse().unwrap(),
                Endpoint::Dialer,
                PortUse::Reuse,
            )
            .expect("a handler for every connection")
    };
    let alive = [connect(1), connect(2)];
    // Another behaviour denies these: the swarm drops their handlers.
    for id in 3..100 {
        drop(connect(id));
    }
    let _last = connect(100);
    assert_eq!(behaviour.connections.len(), alive.len() + 1);
}

#[tokio::test(start_paused = true)]
async fn a_stream_in_a_log_names_its_peer_its_connection_and_its_protocol() {
    let mut network = Network::connect(&Setup::new(1, 1, 1), &[Setup::sender(1)]).await;
    let stream = network.open_one(0).await;
    let text = format!("{stream:?}");
    assert!(text.contains(&stream.peer().to_string()), "{text}");
    let connection = format!("{:?}", stream.connection_id());
    assert!(text.contains(&connection), "{text}");
    assert_eq!(*stream.protocol(), PROTOCOL);
    assert!(text.contains(PROTOCOL.as_ref()), "{text}");
}

#[test]
fn a_refused_limit_is_named_with_its_range() {
    let texts = [
        (BulkLimitsError::PerConnection, "not 1 to 99"),
        (BulkLimitsError::InAll, "above 65536"),
        (BulkLimitsError::StallTimeout, "not 10 to 120 seconds"),
    ];
    for (error, range) in texts {
        assert!(error.to_string().contains(range), "{error}");
    }
}
