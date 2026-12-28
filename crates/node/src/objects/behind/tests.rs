// SPDX-License-Identifier: AGPL-3.0-only
//! What a pull does about a node without a connection: whom the loop dials for it, in which
//! order, and what the next pull knows. No swarm runs: the test plays its loop, and the clock
//! stands still until a test moves it.

use std::{
    collections::HashSet,
    pin::{Pin, pin},
    sync::atomic::{AtomicU8, Ordering},
    task::Poll,
    time::Duration,
};

use clap::Parser as _;
use libp2p::{
    futures::poll,
    swarm::{ConnectionId, dial_opts::DialOpts},
};
use pigeon_net::forwarding::PathNetwork;
use tokio::time::advance;

use super::*;
use crate::{
    config::{Config, PeerAddr},
    forwarding::{Forwarder, LinkSource, PublicEnds},
    identity::test_node_identity,
    nonce_source::NonceSourceError,
    objects::{
        PullLinks,
        links::{LinkWork, NodeWay},
    },
    peer_cache::test_builders::{dial_address, dialer, new_peer, tcp_address},
};

/// Each nonce is below the one before.
struct Falling(AtomicU8);

impl NonceSource for Falling {
    fn fill(&self, bytes: &mut [u8; CHALLENGE_NONCE_BYTES]) -> Result<(), NonceSourceError> {
        bytes.fill(self.0.fetch_sub(1, Ordering::Relaxed));
        Ok(())
    }
}

struct Broken;

impl NonceSource for Broken {
    fn fill(&self, _: &mut [u8; CHALLENGE_NONCE_BYTES]) -> Result<(), NonceSourceError> {
        Err(NonceSourceError)
    }
}

/// The parts of a node that a pull asks.
struct Loop {
    links: PullLinks,
    forwarder: Forwarder,
}

impl Loop {
    /// On the public network, or on a private one whose owner lists the peers `listed`.
    fn new(listed: Option<HashSet<PeerId>>) -> Self {
        let config = Config::try_parse_from(["pigeon-node"]).unwrap();
        let network = match listed {
            Some(_) => PathNetwork::Private,
            None => PathNetwork::Public,
        };
        let forwarding = config.member_forwarding(network).unwrap();
        let limits = forwarding.limits;
        let (key, proof) = test_node_identity();
        let end = OwnEnd {
            inner: key
                .path_end(Some(proof.proof().to_bytes()), limits.handshake())
                .unwrap(),
            judge: Ends::Public(PublicEnds {
                accepted: config.node_proof_policy().unwrap().accepted,
            }),
            limits,
        };
        let links = LinkSource::Dialed(HashSet::new());
        let prefixes = config.gate_config().unwrap().limits.prefixes;
        let forwarder = Forwarder::new(forwarding, key.peer_id(), prefixes, links);
        let relays = listed.is_none().then(|| config.dial_policy());
        let through = ThroughOthers::new(key.peer_id(), end, forwarder.first_hops(), relays);
        Self {
            links: PullLinks::new(4, listed).going(through),
            forwarder,
        }
    }

    fn ready(&mut self, connection: ConnectionId, peer: PeerId, address: Multiaddr) {
        self.links.connected(connection, peer, &dialer(address));
        self.links.is_ready(connection);
    }

    /// What a new pull gets that asks for the ways to `named`, and the peers that are dialed
    /// for it at once.
    async fn reach(&mut self, named: Vec<PeerAddr>) -> (Vec<NodeWay>, Vec<DialOpts>) {
        let nonces = Arc::new(Falling(AtomicU8::new(200)));
        self.reach_with(named, nonces).await
    }

    async fn reach_with(
        &mut self,
        named: Vec<PeerAddr>,
        nonces: Arc<dyn NonceSource>,
    ) -> (Vec<NodeWay>, Vec<DialOpts>) {
        let mut reached = pin!(self.links.sender().of_a_pull(nonces).reach(named));
        assert!(poll!(&mut reached).is_pending());
        let Poll::Ready(LinkWork::Dial(dials)) = poll!(pin!(self.links.next_work())) else {
            panic!("no answer of the loop");
        };
        let Poll::Ready(ways) = poll!(&mut reached) else {
            panic!("a pull waits for a dial");
        };
        (ways, dials)
    }

    /// Lets the pull that opens a stream go on, and says what it needs then. `None` when it
    /// waits for something that runs, or is over.
    async fn next(&mut self, opening: Pin<&mut impl Future>) -> Option<Need> {
        let mut opening = opening;
        // The loop has at most the peers and one connection to answer in between.
        for _ in 0..8 {
            if poll!(opening.as_mut()).is_ready() {
                return None;
            }
            if let Poll::Ready(hop) = poll!(pin!(self.forwarder.next_second_hop())) {
                return Some(Need::Hop(hop.unwrap().connection()));
            }
            match poll!(pin!(self.links.next_work())) {
                Poll::Ready(LinkWork::Dial(mut dials)) => {
                    if let Some(dial) = dials.pop() {
                        assert!(dials.is_empty(), "two dials at once");
                        let peer = dial.get_peer_id().unwrap();
                        return Some(Need::Dial(peer, dial.connection_id()));
                    }
                }
                Poll::Ready(LinkWork::Open(peer, on)) => return Some(Need::Open(peer, on)),
                Poll::Ready(LinkWork::Meet(meeting)) => {
                    return Some(Need::Meet(meeting.peer, meeting.circuit));
                }
                Poll::Pending => {}
            }
        }
        None
    }
}

/// What the loop has to do for a pull.
#[derive(Debug, PartialEq, Eq)]
enum Need {
    Dial(PeerId, ConnectionId),
    Meet(PeerId, Multiaddr),
    /// The first hop of a path, on the connection to a forwarder.
    Hop(ConnectionId),
    /// A stream of the block protocol.
    Open(PeerId, ConnectionId),
}

/// A connection whose number no dial of a test gets.
fn id(number: usize) -> ConnectionId {
    ConnectionId::new_unchecked(2_000_000 + number)
}

fn direct(peer: PeerId) -> PeerAddr {
    PeerAddr {
        addr: dial_address([203, 0, 114, 7], peer),
        peer_id: peer,
    }
}

/// The address of `peer` behind `relay`, which is in the `/16` number `group`.
fn behind(peer: PeerId, relay: PeerId, group: u8) -> PeerAddr {
    let relay = dial_address([198, 100 + group, 0, 1], relay);
    PeerAddr {
        addr: relay.with(Protocol::P2pCircuit).with(Protocol::P2p(peer)),
        peer_id: peer,
    }
}

/// Two peers: a node behind a relay, and that relay.
fn two() -> [PeerId; 2] {
    [(); 2].map(|()| new_peer())
}

/// Plays the loop from the dial to `relay` to the round with the node behind it, which it does
/// not end. Gives the connection to the relay.
async fn to_the_round(
    node: &mut Loop,
    mut opening: Pin<&mut impl Future>,
    named: &PeerAddr,
    relay: PeerId,
) -> ConnectionId {
    let Some(Need::Dial(dialed, connection)) = node.next(opening.as_mut()).await else {
        panic!("the relay is not dialed");
    };
    assert_eq!(dialed, relay);
    assert_eq!(
        node.next(opening.as_mut()).await,
        None,
        "it has no connection"
    );
    node.ready(connection, relay, tcp_address([198, 100, 0, 1]));
    let round = Need::Meet(named.peer_id, named.addr.clone());
    assert_eq!(node.next(opening.as_mut()).await, Some(round));
    assert_eq!(node.next(opening.as_mut()).await, None, "the round runs");
    connection
}

#[tokio::test(start_paused = true)]
async fn a_node_behind_a_relay_gets_one_round_of_hole_punching_and_then_a_path() {
    let [peer, relay] = two();
    let named = behind(peer, relay, 0);
    let mut node = Loop::new(None);
    let (ways, dials) = node.reach(vec![named.clone()]).await;
    assert!(dials.is_empty(), "no address leads directly to it");
    assert_eq!((ways.len(), ways[0].streams()), (1, 1));
    let mut opening = pin!(ways[0].open());
    let connection = to_the_round(&mut node, opening.as_mut(), &named, relay).await;

    node.links.meeting_ended(peer);

    let hop = Need::Hop(connection);
    assert_eq!(node.next(opening.as_mut()).await, Some(hop));
    // The hop is dropped, so its forwarder failed, and there is no other one.
    let opened = poll!(opening).map(Result::err);
    assert_eq!(opened, Poll::Ready(Some(OpenFailure::Unsupported)));
}

/// A direct connection that comes first ends the wait. The relayed one is no way to the node.
#[tokio::test(start_paused = true)]
async fn a_round_that_gives_a_direct_connection_needs_no_path() {
    let [peer, relay] = two();
    let named = behind(peer, relay, 0);
    let mut node = Loop::new(None);
    let (ways, _) = node.reach(vec![named.clone()]).await;
    let mut opening = pin!(ways[0].open());
    to_the_round(&mut node, opening.as_mut(), &named, relay).await;

    node.ready(id(1), peer, named.addr.clone());
    assert_eq!(node.next(opening.as_mut()).await, None, "over the relay");
    node.ready(id(2), peer, tcp_address([203, 0, 114, 7]));

    let stream = Need::Open(peer, id(2));
    assert_eq!(node.next(opening.as_mut()).await, Some(stream));
}

/// The second pull starts its own round while the first one waits.
#[tokio::test(start_paused = true)]
async fn a_direct_connection_ends_the_wait_of_every_pull_from_the_node() {
    let [peer, relay] = two();
    let named = behind(peer, relay, 0);
    let mut node = Loop::new(None);
    let (first, _) = node.reach(vec![named.clone()]).await;
    let (second, _) = node.reach(vec![named.clone()]).await;
    let mut opening = pin!(first[0].open());
    to_the_round(&mut node, opening.as_mut(), &named, relay).await;
    let mut other = pin!(second[0].open());
    let round = Need::Meet(peer, named.addr.clone());
    assert_eq!(node.next(other.as_mut()).await, Some(round));
    assert_eq!(node.next(opening.as_mut()).await, None, "the round runs");

    node.ready(id(1), peer, tcp_address([203, 0, 114, 7]));

    for mut opening in [opening, other] {
        let stream = Need::Open(peer, id(1));
        assert_eq!(node.next(opening.as_mut()).await, Some(stream));
    }
}

/// The relay may have dialed this node a moment ago.
#[tokio::test(start_paused = true)]
async fn a_relay_is_not_dialed_while_a_direct_connection_to_it_gets_ready() {
    let [peer, relay] = two();
    let named = behind(peer, relay, 0);
    let direct = tcp_address([198, 100, 0, 1]);
    let relayed = behind(relay, new_peer(), 1).addr;
    for (connected, address, is_dialed) in [
        (relay, direct.clone(), false),
        (relay, relayed, true),
        (new_peer(), direct, true),
    ] {
        let mut node = Loop::new(None);
        node.links.connected(id(1), connected, &dialer(address));
        let (ways, _) = node.reach(vec![named.clone()]).await;
        let mut opening = pin!(ways[0].open());

        let need = node.next(opening.as_mut()).await;

        if is_dialed {
            assert!(matches!(need, Some(Need::Dial(to, _)) if to == relay));
        } else {
            assert_eq!(need, None, "it waits for the connection");
            node.links.is_ready(id(1));
            let round = Need::Meet(peer, named.addr.clone());
            assert_eq!(node.next(opening.as_mut()).await, Some(round));
        }
    }
}

/// Neither a dial nor a round that never ends holds a pull back.
#[tokio::test(start_paused = true)]
async fn the_dial_has_5_seconds_and_the_round_10() {
    let [peer, relay] = two();
    let named = behind(peer, relay, 0);
    let mut node = Loop::new(None);
    let (ways, dials) = node.reach(vec![direct(peer), named.clone()]).await;
    assert_eq!((ways.len(), ways[0].streams()), (1, 4));
    assert_eq!(dials[0].get_peer_id(), Some(peer));
    let mut opening = pin!(ways[0].open());
    assert_eq!(node.next(opening.as_mut()).await, None);
    advance(Duration::from_millis(4_990)).await;
    assert_eq!(node.next(opening.as_mut()).await, None, "before the 5 s");
    advance(Duration::from_millis(20)).await;
    let connection = to_the_round(&mut node, opening.as_mut(), &named, relay).await;

    advance(Duration::from_millis(9_980)).await;
    assert_eq!(node.next(opening.as_mut()).await, None, "before the 10 s");
    advance(Duration::from_millis(30)).await;

    let hop = Need::Hop(connection);
    assert_eq!(node.next(opening.as_mut()).await, Some(hop));
}

/// The result is kept for ten minutes, and a direct connection clears it at once.
#[tokio::test(start_paused = true)]
async fn the_next_pull_starts_with_the_forwarder_until_the_result_is_old_or_wrong() {
    let [peer, relay] = two();
    let named = vec![direct(peer), behind(peer, relay, 0)];
    for is_visited in [true, false] {
        let mut node = Loop::new(None);
        let (ways, dials) = node.reach(named.clone()).await;
        let mut opening = pin!(ways[0].open());
        assert_eq!(node.next(opening.as_mut()).await, None);
        node.links.dial_ended(dials[0].connection_id());
        let connection = to_the_round(&mut node, opening.as_mut(), &named[1], relay).await;
        node.links.meeting_ended(peer);
        let hop = Need::Hop(connection);
        assert_eq!(node.next(opening.as_mut()).await, Some(hop));
        assert!(poll!(opening).is_ready(), "the pull is over");

        advance(Duration::from_secs(599)).await;
        let (ways, dials) = node.reach(named.clone()).await;
        assert!(dials.is_empty(), "a direct dial inside the ten minutes");
        let mut opening = pin!(ways[0].open());
        let hop = Need::Hop(connection);
        assert_eq!(node.next(opening.as_mut()).await, Some(hop), "no round");

        if is_visited {
            node.ready(id(1), peer, tcp_address([203, 0, 114, 7]));
            node.links.closed(id(1));
        } else {
            advance(Duration::from_secs(1)).await;
        }
        let (_, dials) = node.reach(named.clone()).await;
        assert_eq!(dials.len(), 1, "visited: {is_visited}");
    }
}

/// A circuit address beside an open connection gives no second way to the node.
#[tokio::test]
async fn a_node_with_a_connection_has_that_way_alone() {
    let [peer, relay] = two();
    let mut node = Loop::new(None);
    node.ready(id(1), peer, tcp_address([203, 0, 114, 7]));

    let (ways, dials) = node.reach(vec![behind(peer, relay, 0), direct(peer)]).await;

    assert!(dials.is_empty());
    assert_eq!((ways.len(), ways[0].streams()), (1, 4));
    let mut opening = pin!(ways[0].open());
    let stream = Need::Open(peer, id(1));
    assert_eq!(node.next(opening.as_mut()).await, Some(stream));
}

/// Five relays are named, two of them in one `/16`. Each is dialed once, for the round and for
/// a path together.
#[tokio::test]
async fn at_most_three_named_relays_are_dialed_and_one_of_each_16() {
    let peer = new_peer();
    let relays = [1, 2, 3, 0, 0].map(|group| (new_peer(), group));
    let named = relays.map(|(relay, group)| behind(peer, relay, group));
    let mut node = Loop::new(None);
    let (ways, dials) = node.reach(named.to_vec()).await;
    assert!(dials.is_empty());
    assert_eq!(ways[0].streams(), 2, "the paths to one node");

    let mut opening = pin!(ways[0].open());
    let mut groups = Vec::new();
    while let Some(need) = node.next(opening.as_mut()).await {
        let Need::Dial(dialed, connection) = need else {
            panic!("{need:?} without a relay");
        };
        let relay = relays.iter().find(|(relay, _)| *relay == dialed);
        groups.push(relay.unwrap().1);
        node.links.dial_ended(connection);
    }

    // The nonces fall, so the last one that is named comes first.
    assert_eq!(groups, [0, 3, 2]);
}

#[test]
fn each_item_gets_its_place_from_its_own_nonce() {
    let falling = Falling(AtomicU8::new(9));
    assert_eq!(shuffled(vec![1, 2, 3], &falling), Some(vec![3, 2, 1]));
    assert_eq!(shuffled(vec![1, 2, 3], &Broken), None);
}

/// An order that others could guess is worse than no path.
#[tokio::test]
async fn without_nonces_nobody_is_asked_for_a_path() {
    let [peer, other] = two();
    for listed in [None, Some([peer].into())] {
        let is_private = listed.is_some();
        let mut node = Loop::new(listed);
        node.ready(id(1), other, tcp_address([198, 100, 0, 1]));
        let named = if is_private {
            direct(peer)
        } else {
            behind(peer, other, 0)
        };
        let (ways, dials) = node.reach_with(vec![named], Arc::new(Broken)).await;
        for dial in dials {
            node.links.dial_ended(dial.connection_id());
        }

        assert_eq!(node.next(pin!(ways[0].open())).await, None);
        let opened = poll!(pin!(ways[0].open())).map(Result::err);
        assert_eq!(opened, Poll::Ready(Some(OpenFailure::Relayed)));
    }
}

/// A member needs no place in the list of the owner to forward. The target itself is none.
#[tokio::test]
async fn on_a_private_network_the_connected_members_are_the_forwarders() {
    let [peer, member] = two();
    let mut node = Loop::new(Some([peer].into()));
    node.ready(id(1), member, tcp_address([198, 100, 0, 1]));
    let (ways, dials) = node.reach(vec![direct(peer)]).await;
    let mut opening = pin!(ways[0].open());
    assert_eq!(node.next(opening.as_mut()).await, None, "the dial runs");

    node.links.dial_ended(dials[0].connection_id());

    assert_eq!(node.next(opening.as_mut()).await, Some(Need::Hop(id(1))));
}
