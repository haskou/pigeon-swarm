// SPDX-License-Identifier: AGPL-3.0-only
//! What the pulls of a network get of its connections: whom the loop dials, what a stream to a
//! node waits for, and from when a connection is a way.

use std::{pin::pin, task::Poll};

use libp2p::{StreamProtocol, futures::poll};
use pigeon_net::{blocks::BlockSource, bulk::OpenFailure};

use super::*;
use crate::peer_cache::test_builders::{dialer, tcp_address};

/// A connection whose number no dial of a test gets.
fn id(number: usize) -> ConnectionId {
    ConnectionId::new_unchecked(1_000_000 + number)
}

/// The address of `peer` at a host with this last byte.
fn at(peer: PeerId, host: u8) -> PeerAddr {
    let address = tcp_address([203, 0, 114, host]);
    PeerAddr {
        addr: address.with_p2p(peer).unwrap(),
        peer_id: peer,
    }
}

/// The dials that the loop has to make now.
async fn dials(links: &mut PullLinks) -> Vec<DialOpts> {
    match poll!(pin!(links.next_work())) {
        Poll::Ready(LinkWork::Dial(dials)) => dials,
        Poll::Ready(LinkWork::Open(..) | LinkWork::Meet(_)) => panic!("no dial"),
        Poll::Pending => panic!("nothing to do"),
    }
}

/// Connects `connection` to `peer`; its other end serves nothing yet.
fn connect(links: &mut PullLinks, connection: ConnectionId, peer: PeerId) {
    links.connected(connection, peer, &dialer(tcp_address([203, 0, 114, 7])));
}

/// What a pull gets that asks for the ways to `named`, and the dials of the loop for it.
async fn reach(
    links: &mut PullLinks,
    named: Vec<PeerAddr>,
) -> (Vec<impl BlockSource + use<>>, Dials) {
    let mut reached = pin!(links.sender().reach(named));
    assert!(poll!(&mut reached).is_pending());
    let dials = Dials(dials(links).await);
    let Poll::Ready(ways) = poll!(&mut reached) else {
        panic!("a pull waits for a dial");
    };
    (ways, dials)
}

struct Dials(Vec<DialOpts>);

impl Dials {
    fn to(&self, peer: PeerId) -> ConnectionId {
        let mut dials = self.0.iter();
        let dial = dials.find(|dial| dial.get_peer_id() == Some(peer));
        dial.expect("a dial").connection_id()
    }
}

fn peers(ways: &[impl BlockSource]) -> Vec<PeerId> {
    ways.iter().map(BlockSource::peer).collect()
}

/// Asks each way for a stream. The connections on which the swarm has to open one, and the ways
/// that say at once that they have none.
async fn opens(
    links: &mut PullLinks,
    ways: &[impl BlockSource],
) -> (Vec<(PeerId, ConnectionId)>, Vec<PeerId>) {
    let (mut opens, mut without) = (Vec::new(), Vec::new());
    for way in ways {
        let mut opening = pin!(way.open());
        match poll!(&mut opening).map(Result::err) {
            Poll::Ready(Some(OpenFailure::Relayed)) => without.push(way.peer()),
            Poll::Ready(other) => panic!("{other:?}"),
            Poll::Pending => {}
        }
        match poll!(pin!(links.next_work())) {
            Poll::Ready(LinkWork::Open(peer, connection)) => opens.push((peer, connection)),
            Poll::Ready(LinkWork::Dial(_) | LinkWork::Meet(_)) => panic!("a dial"),
            Poll::Pending => {}
        }
    }
    (opens, without)
}

/// On the public network the other end offers the block protocol only after both proofs.
#[tokio::test]
async fn a_connection_is_a_way_only_once_it_is_ready() {
    let peer = PeerId::random();
    let mut links = PullLinks::new(4, None);
    let (ways, dials) = reach(&mut links, vec![at(peer, 7)]).await;
    let dial = dials.to(peer);
    assert_eq!((peers(&ways), ways[0].streams()), (vec![peer], 4));
    let nothing = (vec![], vec![]);
    assert_eq!(opens(&mut links, &ways).await, nothing);

    connect(&mut links, dial, peer);
    assert_eq!(opens(&mut links, &ways).await, nothing, "before the proofs");
    links.is_ready(dial);

    assert_eq!(opens(&mut links, &ways).await, (vec![(peer, dial)], vec![]));
}

/// Its connection could close while a pull waits for a dead address without a stream.
#[tokio::test]
async fn a_node_that_is_connected_waits_for_no_dial_to_another_one() {
    let [near, quick, slow] = [(); 3].map(|()| PeerId::random());
    let mut links = PullLinks::new(4, None);
    connect(&mut links, id(1), near);
    links.is_ready(id(1));

    let named = vec![at(slow, 1), at(quick, 2), at(near, 3)];
    let (ways, dials) = reach(&mut links, named).await;

    // A download asks the ways in their order for the first piece.
    assert_eq!(ways[0].peer(), near);
    assert_eq!(ways.len(), 3);
    let expected = (vec![(near, id(1))], vec![]);
    assert_eq!(opens(&mut links, &ways).await, expected);
    connect(&mut links, dials.to(quick), quick);
    links.is_ready(dials.to(quick));
    let expected = (vec![(near, id(1)), (quick, dials.to(quick))], vec![]);
    assert_eq!(opens(&mut links, &ways).await, expected);
}

/// A connection that is never made, one that closes before it is ready, and one that is not
/// made while the node comes in by itself.
#[tokio::test]
async fn a_dial_that_ends_without_a_way_leaves_only_a_connection_that_came_meanwhile() {
    let [fails, closes, comes] = [(); 3].map(|()| PeerId::random());
    let mut links = PullLinks::new(4, None);
    let named = vec![at(fails, 1), at(closes, 2), at(comes, 3)];
    let (ways, dials) = reach(&mut links, named).await;

    links.dial_ended(id(9));
    connect(&mut links, id(1), comes);
    links.is_ready(id(1));
    assert_eq!(opens(&mut links, &ways).await, (vec![], vec![]));
    links.dial_ended(dials.to(fails));
    connect(&mut links, dials.to(closes), closes);
    links.closed(dials.to(closes));
    links.dial_ended(dials.to(comes));

    let (opened, mut without) = opens(&mut links, &ways).await;
    assert_eq!(opened, [(comes, id(1))]);
    without.sort();
    let mut gone = [fails, closes];
    gone.sort();
    assert_eq!(without, gone);
}

#[tokio::test]
async fn a_node_is_dialed_once_and_only_when_no_connection_leads_to_it() {
    let [near, far] = [(); 2].map(|()| PeerId::random());
    let mut links = PullLinks::new(4, None);
    connect(&mut links, id(1), near);
    links.is_ready(id(1));
    let (ways, dials) = reach(&mut links, vec![at(near, 1)]).await;
    assert!(dials.0.is_empty(), "it is connected");
    assert_eq!(peers(&ways), [near]);

    // Two addresses of one node are one dial.
    let named = vec![at(far, 2), at(near, 1), at(far, 3)];
    let (ways, dials) = reach(&mut links, named).await;
    assert_eq!(dials.0.len(), 1);
    assert_eq!(peers(&ways), [near, far]);
    let dial = dials.to(far);
    connect(&mut links, dial, far);
    links.is_ready(dial);
    let expected = (vec![(near, id(1)), (far, dial)], vec![]);
    assert_eq!(opens(&mut links, &ways).await, expected);
}

/// A pull asks for the ways again before the blocks. A new order may have better addresses.
#[tokio::test]
async fn a_dial_that_runs_serves_the_next_look_with_the_same_addresses() {
    let peer = PeerId::random();
    let mut links = PullLinks::new(4, None);
    let (first, dials) = reach(&mut links, vec![at(peer, 1)]).await;
    let dial = dials.to(peer);

    let (second, dials) = reach(&mut links, vec![at(peer, 1)]).await;
    assert!(dials.0.is_empty(), "a second dial");
    let (_, dials) = reach(&mut links, vec![at(peer, 2)]).await;
    assert_ne!(dials.to(peer), dial);

    connect(&mut links, dial, peer);
    links.is_ready(dial);
    for ways in [first, second] {
        assert_eq!(opens(&mut links, &ways).await, (vec![(peer, dial)], vec![]));
    }
}

/// The connection closed while the pull read its files.
#[tokio::test]
async fn a_node_whose_connection_closed_is_dialed_at_the_next_look() {
    let peer = PeerId::random();
    let mut links = PullLinks::new(4, None);
    connect(&mut links, id(1), peer);
    links.is_ready(id(1));
    let (_, dials) = reach(&mut links, vec![at(peer, 1)]).await;
    assert!(dials.0.is_empty());

    links.closed(id(1));

    let (ways, dials) = reach(&mut links, vec![at(peer, 1)]).await;
    connect(&mut links, dials.to(peer), peer);
    links.is_ready(dials.to(peer));
    let expected = (vec![(peer, dials.to(peer))], vec![]);
    assert_eq!(opens(&mut links, &ways).await, expected);
}

/// The command refuses such an order too. The loop does not rely on it.
#[tokio::test]
async fn a_private_loop_takes_only_listed_nodes() {
    let [listed, member] = [(); 2].map(|()| PeerId::random());
    let mut links = PullLinks::new(4, Some([listed].into()));
    for (number, peer) in [(1, listed), (2, member)] {
        connect(&mut links, id(number), peer);
        links.is_ready(id(number));
    }
    let named = vec![at(member, 1), at(listed, 2), at(PeerId::random(), 3)];

    let (ways, dials) = reach(&mut links, named).await;

    assert!(dials.0.is_empty(), "a stranger is dialed");
    assert_eq!(peers(&ways), [listed]);
}

#[tokio::test]
async fn a_loop_that_ended_has_no_way() {
    let mut links = PullLinks::new(4, None);
    let sender = links.sender();
    let (ways, _) = reach(&mut links, vec![at(PeerId::random(), 1)]).await;
    let mut reached = pin!(sender.clone().reach(vec![at(PeerId::random(), 2)]));
    assert!(poll!(&mut reached).is_pending());

    drop(links);

    assert!(matches!(poll!(&mut reached), Poll::Ready(ways) if ways.is_empty()));
    assert!(sender.reach(Vec::new()).await.is_empty());
    let opened = poll!(pin!(ways[0].open())).map(Result::err);
    assert_eq!(opened, Poll::Ready(Some(OpenFailure::Relayed)));
}

#[tokio::test]
async fn a_refused_stream_of_the_block_protocol_ends_the_open_and_another_event_comes_back() {
    let peer = PeerId::random();
    let mut links = PullLinks::new(4, None);
    connect(&mut links, id(1), peer);
    links.is_ready(id(1));
    let ways = links.sources.of(&[peer]);
    let mut opening = pin!(ways[0].open());
    assert!(poll!(&mut opening).is_pending());
    let work = poll!(pin!(links.next_work()));
    assert!(matches!(work, Poll::Ready(LinkWork::Open(to, on)) if (to, on) == (peer, id(1))));
    let failed = |protocol| BulkEvent::OpenFailed {
        peer,
        connection_id: id(1),
        protocol,
        failure: OpenFailure::Unsupported,
    };

    let other = links.take(failed(StreamProtocol::new("/pigeon/member-forwarding/1")));
    assert!(matches!(other, Some(BulkEvent::OpenFailed { .. })));
    assert!(poll!(&mut opening).is_pending());

    assert!(links.take(failed(blocks_protocol())).is_none());
    let opened = poll!(&mut opening).map(Result::err);
    assert_eq!(opened, Poll::Ready(Some(OpenFailure::Unsupported)));
}
