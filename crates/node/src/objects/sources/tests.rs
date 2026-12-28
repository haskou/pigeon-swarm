// SPDX-License-Identifier: AGPL-3.0-only
//! Which connections are a way to a node, and what a pull hears when one ends.

use std::{future::poll_fn, pin::pin, task::Poll, time::Duration};

use libp2p::{Multiaddr, multiaddr::Protocol};
use tokio::time::{Instant, timeout};

use super::*;
use crate::peer_cache::test_builders::{dialer, listener, tcp_address};

/// Under the clock of the test, so nobody waits for it.
const BOUND: Duration = Duration::from_secs(10);

fn id(number: usize) -> ConnectionId {
    ConnectionId::new_unchecked(number)
}

fn direct() -> ConnectedPoint {
    dialer(tcp_address([203, 0, 114, 7]))
}

/// The address of `peer` behind the relay at `203.0.114.9`.
fn through_a_relay(peer: PeerId) -> Multiaddr {
    let relay = PeerId::random();
    format!("/ip4/203.0.114.9/tcp/4001/p2p/{relay}/p2p-circuit/p2p/{peer}")
        .parse()
        .unwrap()
}

/// A connection that `peer` made to this node through the relay. Only the address of this end
/// says so.
fn relayed_to_us(peer: PeerId) -> ConnectedPoint {
    ConnectedPoint::Listener {
        local_addr: through_a_relay(peer),
        send_back_addr: Multiaddr::empty().with(Protocol::P2p(peer)),
    }
}

fn connections(ways: &[DirectSource]) -> Vec<ConnectionId> {
    let mut found: Vec<_> = ways.iter().map(DirectSource::connection).collect();
    found.sort();
    found
}

#[test]
fn a_relayed_connection_is_no_source_beside_a_direct_one() {
    let [near, far, other] = [(); 3].map(|()| PeerId::random());
    let mut sources = PullSources::new(4);
    sources.connected(id(1), near, &dialer(through_a_relay(near)));
    sources.connected(id(2), near, &direct());
    sources.connected(id(3), near, &relayed_to_us(near));
    sources.connected(id(4), near, &listener(tcp_address([203, 0, 114, 8])));
    sources.connected(id(5), far, &dialer(through_a_relay(far)));
    sources.connected(id(6), other, &direct());

    let ways = sources.of(&[near, far]);

    // The node that has only a relayed connection is not there at all, so nobody counts it
    // among the nodes that were asked.
    assert_eq!(connections(&ways), [id(2), id(4)]);
    for way in &ways {
        assert_eq!((way.peer(), way.streams()), (near, 4));
    }
    sources.closed(id(2));
    assert_eq!(connections(&sources.of(&[near, far])), [id(4)]);
}

/// How `opening` ends, and after how long. `None` when it does not end.
async fn end_of(
    opening: impl Future<Output = Result<BulkStream, OpenFailure>>,
) -> (Option<Option<OpenFailure>>, Duration) {
    let start = Instant::now();
    let ended = timeout(BOUND, opening).await;
    (ended.ok().map(Result::err), start.elapsed())
}

#[tokio::test(start_paused = true)]
async fn an_open_whose_connection_ends_is_a_failed_open() {
    let peer = PeerId::random();
    let mut sources = PullSources::new(4);
    for number in [1, 2] {
        sources.connected(id(number), peer, &direct());
    }
    let ways = sources.of(&[peer]);
    let at = |number| ways.iter().find(|way| way.connection() == id(number));
    let (ending, staying) = (at(1).unwrap(), at(2).unwrap());
    let mut first = pin!(ending.open());
    let mut second = pin!(ending.open());
    let mut other = pin!(staying.open());
    let is_waiting = poll_fn(|cx| {
        let all = [
            first.as_mut().poll(cx).is_pending(),
            second.as_mut().poll(cx).is_pending(),
            other.as_mut().poll(cx).is_pending(),
        ];
        Poll::Ready(all)
    });
    assert_eq!(is_waiting.await, [true; 3]);
    for number in [1, 1, 2] {
        assert_eq!(sources.next_open().await, (peer, id(number)));
    }

    // The swarm says nothing about a stream whose connection ended.
    sources.closed(id(1));

    let failed = (Some(Some(OpenFailure::Failed)), Duration::ZERO);
    assert_eq!(end_of(first).await, failed);
    assert_eq!(end_of(second).await, failed);
    // Control: the stream of the other connection waits for its own answer.
    sources.open_failed(id(2), OpenFailure::Unsupported);
    let unsupported = (Some(Some(OpenFailure::Unsupported)), Duration::ZERO);
    assert_eq!(end_of(other).await, unsupported);

    // A pull may still have the way when its connection is gone.
    let late = async {
        tokio::select! {
            biased;
            ended = end_of(ending.open()) => ended,
            _ = async { loop { sources.next_open().await; } } => unreachable!("it has no end"),
        }
    };
    assert_eq!(late.await, failed);
}
