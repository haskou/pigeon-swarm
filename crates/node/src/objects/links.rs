// SPDX-License-Identifier: AGPL-3.0-only
//! What one swarm loop does for the pulls of its network: it dials the nodes that a pull names,
//! opens its streams, and says which connections can carry them.
//!
//! A connection is a way to its peer once the other end offers the block protocol. On the public
//! network that is after both proofs of work: the dialer hears of it with the answer to its own
//! proof (ADR 0034 section 2.4).
//!
//! A pull gets the ways to its nodes at once. A stream to a node that is dialed waits for that
//! dial alone, so no dead address holds back a node that is connected. What follows when a dial
//! gives no connection is in [`behind`](super::behind).

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use libp2p::{
    Multiaddr, PeerId, Swarm,
    core::ConnectedPoint,
    futures::{FutureExt as _, future::Shared},
    swarm::{
        ConnectionId, NetworkBehaviour,
        dial_opts::{DialOpts, PeerCondition},
    },
};
use pigeon_net::{
    blocks::{BlockSource, protocol as blocks_protocol},
    bulk::{BulkBehaviour, BulkEvent, OpenFailure},
    forwarding::OWN_PATHS_TO_A_TARGET,
};
use tokio::sync::{mpsc, oneshot};

use super::{
    behind::{Fallback, FarNode, PullPaths, ThroughOthers},
    sources::{DirectSource, PullSources, WayStream},
};
use crate::{
    config::PeerAddr, connection_gate::ConnectionPath, nonce_source::NonceSource,
    relay::circuit_dials::is_behind_a_relay,
};

/// What a pull asks a swarm loop for.
enum Ask {
    /// The ways to the nodes of its order.
    Reach(Reach),
    /// A connection to a forwarder, dialed at this address when there is none.
    Connect {
        forwarder: PeerId,
        address: Option<Multiaddr>,
        way: oneshot::Sender<DialedWay>,
    },
    /// The peers with a connection.
    Members(oneshot::Sender<HashSet<PeerId>>),
    /// A round of hole punching.
    Meet {
        meeting: Meeting,
        met: oneshot::Sender<DirectSource>,
    },
}

/// The ways to `peers` for one pull.
struct Reach {
    peers: Vec<PeerAddr>,
    pull: Option<Arc<PullPaths>>,
    ways: oneshot::Sender<Vec<NodeWay>>,
}

/// One round of hole punching with a peer, over a circuit through a relay that has a connection.
pub(crate) struct Meeting {
    pub(crate) peer: PeerId,
    pub(crate) circuit: Multiaddr,
}

/// The way from the pulls to one swarm loop. A loop that ended drops each question, and so its
/// answer.
#[derive(Clone)]
pub(super) struct LoopSender(mpsc::UnboundedSender<Ask>);

impl LoopSender {
    /// A direct connection to `forwarder`, dialed at `address` when there is none.
    pub(super) async fn connect(
        &self,
        forwarder: PeerId,
        address: Option<Multiaddr>,
    ) -> Option<DirectSource> {
        let (way, connecting) = oneshot::channel();
        let _ = self.0.send(Ask::Connect {
            forwarder,
            address,
            way,
        });
        connecting.await.ok()?.await.ok()
    }

    /// The peers with a direct connection, in no order.
    pub(super) async fn members(&self) -> Vec<PeerId> {
        let (members, connected) = oneshot::channel();
        let _ = self.0.send(Ask::Members(members));
        connected.await.unwrap_or_default().into_iter().collect()
    }

    /// The direct connection that a round of hole punching with `peer` gives, over `circuit`.
    pub(super) async fn meet(&self, peer: PeerId, circuit: Multiaddr) -> Option<DirectSource> {
        let (met, meets) = oneshot::channel();
        let meeting = Meeting { peer, circuit };
        let _ = self.0.send(Ask::Meet { meeting, met });
        meets.await.ok()
    }
}

/// Where the pulls of one network ask for ways. The copies of one belong to the same pull.
#[derive(Clone)]
pub(super) struct LinkSender {
    link: LoopSender,
    /// `None` for a sender that belongs to no pull yet. It gives only direct ways.
    pull: Option<Arc<PullPaths>>,
}

impl LinkSender {
    /// The sender of a new pull, which draws the order of its forwarders from `nonces`.
    pub(super) fn of_a_pull(&self, nonces: Arc<dyn NonceSource>) -> Self {
        Self {
            link: self.link.clone(),
            pull: Some(Arc::new(PullPaths::new(nonces))),
        }
    }

    /// The ways to `peers`, the open connections first; none at all when the loop ended.
    pub(super) async fn reach(self, peers: Vec<PeerAddr>) -> Vec<NodeWay> {
        let (ways, reached) = oneshot::channel();
        let pull = self.pull;
        let _ = self.link.0.send(Ask::Reach(Reach { peers, pull, ways }));
        reached.await.unwrap_or_default()
    }
}

/// The way to one node of an order.
pub(super) enum NodeWay {
    /// Over an open connection.
    Open(DirectSource),
    /// To a node without one.
    Far(Box<FarNode>),
}

/// The way that a dial gives, or an error when it ends without one.
pub(super) type DialedWay = Shared<oneshot::Receiver<DirectSource>>;

impl BlockSource for NodeWay {
    type Stream = WayStream;

    fn peer(&self) -> PeerId {
        match self {
            Self::Open(source) => source.peer(),
            Self::Far(node) => node.peer(),
        }
    }

    fn streams(&self) -> usize {
        match self {
            Self::Open(source) => source.streams(),
            Self::Far(node) => node.streams(),
        }
    }

    async fn open(&self) -> Result<WayStream, OpenFailure> {
        match self {
            Self::Open(source) => source.open().await.map(WayStream::Left),
            Self::Far(node) => node.open().await,
        }
    }
}

/// The addresses that an order has for one node.
#[derive(Default)]
struct Addresses {
    direct: Vec<Multiaddr>,
    /// Those behind a relay.
    circuits: Vec<Multiaddr>,
}

/// A dial that runs.
struct Dialing {
    peer: PeerId,
    addresses: Vec<Multiaddr>,
    /// Dropped without a message when the dial gives no way.
    found: oneshot::Sender<DirectSource>,
    way: DialedWay,
}

/// What a swarm loop has to do for a pull.
pub(crate) enum LinkWork {
    /// Dial the nodes of an order.
    Dial(Vec<DialOpts>),
    /// Open a stream of the block protocol.
    Open(PeerId, ConnectionId),
    /// Dial a peer through a relay, so that both try to connect directly.
    Meet(Meeting),
}

/// The connections of one instance for its pulls.
pub(crate) struct PullLinks {
    sources: PullSources,
    /// The connections whose other end does not offer the block protocol yet.
    new: HashMap<ConnectionId, (PeerId, ConnectedPoint)>,
    /// The nodes that a private network may pull from; `None` on the public one.
    listed: Option<HashSet<PeerId>>,
    /// `None` when a direct connection is the only way to a node.
    through: Option<ThroughOthers>,
    ask: LoopSender,
    asked: mpsc::UnboundedReceiver<Ask>,
    dialing: HashMap<ConnectionId, Dialing>,
    /// The pulls that wait for the round of hole punching with a peer.
    meeting: HashMap<PeerId, Vec<oneshot::Sender<DirectSource>>>,
}

impl PullLinks {
    /// An instance without a connection, whose connections carry `streams` streams at once. A
    /// private network pulls only from the nodes `listed`.
    pub(crate) fn new(streams: usize, listed: Option<HashSet<PeerId>>) -> Self {
        let (ask, asked) = mpsc::unbounded_channel();
        Self {
            sources: PullSources::new(streams),
            new: HashMap::new(),
            listed,
            through: None,
            ask: LoopSender(ask),
            asked,
            dialing: HashMap::new(),
            meeting: HashMap::new(),
        }
    }

    /// The same, and a pull goes `through` other nodes to one that it cannot reach.
    pub(crate) fn going(self, through: ThroughOthers) -> Self {
        Self {
            through: Some(through),
            ..self
        }
    }

    /// Where the pulls of this network ask.
    pub(super) fn sender(&self) -> LinkSender {
        LinkSender {
            link: self.ask.clone(),
            pull: None,
        }
    }

    /// A connection to `peer` was made. It carries nothing until [`Self::is_ready`].
    pub(crate) fn connected(
        &mut self,
        connection: ConnectionId,
        peer: PeerId,
        endpoint: &ConnectedPoint,
    ) {
        self.new.insert(connection, (peer, endpoint.clone()));
    }

    /// The other end of `connection` offers the block protocol from now on, if it has it.
    pub(crate) fn is_ready(&mut self, connection: ConnectionId) {
        if let Some((peer, endpoint)) = self.new.remove(&connection) {
            self.sources.connected(connection, peer, &endpoint);
            self.dial_ended(connection);
            if ConnectionPath::at(&endpoint) == ConnectionPath::Relayed {
                // The two may still meet over it.
                return;
            }
            if let Some(through) = &self.through {
                through.reached(&peer);
            }
            self.meeting_ended(peer);
        }
    }

    /// A connection ended.
    pub(crate) fn closed(&mut self, connection: ConnectionId) {
        self.new.remove(&connection);
        self.sources.closed(connection);
        self.dial_ended(connection);
    }

    /// The dial of `connection` ended. Its peer may have another connection meanwhile.
    pub(crate) fn dial_ended(&mut self, connection: ConnectionId) {
        let Some(dialing) = self.dialing.remove(&connection) else {
            return;
        };
        if let Some(way) = self.sources.of(&[dialing.peer]).pop() {
            // A pull that ended meanwhile waits for no way.
            let _ = dialing.found.send(way);
        }
    }

    /// The round of hole punching with `peer` ended, or a direct connection to it came first.
    pub(crate) fn meeting_ended(&mut self, peer: PeerId) {
        for met in self.meeting.remove(&peer).into_iter().flatten() {
            if let Some(way) = self.sources.of(&[peer]).pop() {
                // A pull that ended meanwhile waits for no way.
                let _ = met.send(way);
            }
        }
    }

    /// Waits until a pull needs something. Nothing is lost when this is dropped.
    pub(crate) async fn next_work(&mut self) -> LinkWork {
        tokio::select! {
            (peer, connection) = self.sources.next_open() => LinkWork::Open(peer, connection),
            // This end holds a sender, so the channel never closes.
            Some(ask) = self.asked.recv() => self.answer(ask),
        }
    }

    /// Answers `ask`, and gives what the loop has to do for it: often no dial at all. A pull
    /// that ended meanwhile drops its answer.
    fn answer(&mut self, ask: Ask) -> LinkWork {
        match ask {
            Ask::Reach(reach) => return LinkWork::Dial(self.begin(reach)),
            Ask::Connect {
                forwarder,
                address,
                way,
            } => {
                let (dial, found) = self.connect(forwarder, address);
                if let Some(found) = found {
                    let _ = way.send(found);
                }
                return LinkWork::Dial(dial.into_iter().collect());
            }
            Ask::Members(members) => {
                let _ = members.send(self.sources.peers());
            }
            Ask::Meet { meeting, met } => {
                if let Some(way) = self.sources.of(&[meeting.peer]).pop() {
                    let _ = met.send(way);
                } else {
                    let waiting = self.meeting.entry(meeting.peer).or_default();
                    waiting.retain(|met| !met.is_closed());
                    waiting.push(met);
                    return LinkWork::Meet(meeting);
                }
            }
        }
        LinkWork::Dial(Vec::new())
    }

    /// Answers `reach` with the ways to its nodes, and gives the dials for those that no
    /// connection and no dial to the same addresses leads to, one for each node.
    fn begin(&mut self, reach: Reach) -> Vec<DialOpts> {
        let mut far: HashMap<PeerId, Addresses> = HashMap::new();
        for peer in reach.peers {
            let listed = self.listed.as_ref();
            if listed.is_none_or(|listed| listed.contains(&peer.peer_id)) {
                let addresses = far.entry(peer.peer_id).or_default();
                if is_behind_a_relay(&peer.addr) {
                    addresses.circuits.push(peer.addr);
                } else {
                    addresses.direct.push(peer.addr);
                }
            }
        }
        let peers: Vec<PeerId> = far.keys().copied().collect();
        let open = self.sources.of(&peers);
        far.retain(|peer, _| open.iter().all(|way| way.peer() != *peer));
        let mut ways: Vec<NodeWay> = open.into_iter().map(NodeWay::Open).collect();
        let mut dials = Vec::new();
        for (peer, addresses) in far {
            let (dial, node) = self.far_node(peer, addresses, reach.pull.as_ref());
            dials.extend(dial);
            ways.extend(node.map(|node| NodeWay::Far(Box::new(node))));
        }
        // A pull that ended meanwhile drops the ways.
        let _ = reach.ways.send(ways);
        dials
    }

    /// The way to `peer`, which has no connection, and the dial that it needs. No way when none
    /// of its addresses leads anywhere.
    fn far_node(
        &mut self,
        peer: PeerId,
        addresses: Addresses,
        pull: Option<&Arc<PullPaths>>,
    ) -> (Option<DialOpts>, Option<FarNode>) {
        let (fallback, behind) = self.fallback(peer, addresses.circuits, pull);
        let is_known = fallback.as_ref().is_some_and(|fallback| fallback.is_known);
        if is_known || addresses.direct.is_empty() {
            let node = fallback.map(|fallback| FarNode::new(peer, behind, None, Some(fallback)));
            return (None, node);
        }
        let running = self.running_dial(peer, &addresses.direct);
        let (dial, way) = if let Some(way) = running {
            (None, way)
        } else {
            let (dial, way) = self.dial(peer, addresses.direct);
            (Some(dial), way)
        };
        let streams = self.sources.streams();
        (dial, Some(FarNode::new(peer, streams, Some(way), fallback)))
    }

    /// How `pull` goes on without a direct connection to `peer`, and the streams that it has
    /// then. On the public network only through a relay that `circuits` name.
    fn fallback(
        &self,
        peer: PeerId,
        circuits: Vec<Multiaddr>,
        pull: Option<&Arc<PullPaths>>,
    ) -> (Option<Fallback>, usize) {
        let Some((through, pull)) = self.through.as_ref().zip(pull) else {
            return (None, 0);
        };
        let forwarders = if self.listed.is_some() {
            // The peer is none of them: it has no connection.
            self.sources.peers().len()
        } else {
            through.relays(&circuits, &peer).len()
        };
        if forwarders == 0 && self.listed.is_none() {
            return (None, 0);
        }
        let fallback = Fallback {
            through: through.clone(),
            pull: Arc::clone(pull),
            link: self.ask.clone(),
            circuits,
            // Without a forwarder there is nothing but the direct dial.
            is_known: forwarders > 0 && through.is_unreachable(&peer),
        };
        (Some(fallback), forwarders.min(OWN_PATHS_TO_A_TARGET))
    }

    /// The way to `forwarder`: its connection, also one that is not ready yet, or a dial to it
    /// at `address`. A dial that runs is not doubled.
    fn connect(
        &mut self,
        forwarder: PeerId,
        address: Option<Multiaddr>,
    ) -> (Option<DialOpts>, Option<DialedWay>) {
        if let Some(source) = self.sources.of(&[forwarder]).pop() {
            let (found, way) = oneshot::channel();
            let _ = found.send(source);
            return (None, Some(way.shared()));
        }
        let mut dialing = self.dialing.values();
        if let Some(dial) = dialing.find(|dial| dial.peer == forwarder) {
            return (None, Some(dial.way.clone()));
        }
        let mut new = self.new.iter();
        let new = new.find(|(_, (peer, point))| {
            *peer == forwarder && ConnectionPath::at(point) == ConnectionPath::Direct
        });
        if let Some((connection, _)) = new {
            let connection = *connection;
            return (
                None,
                Some(self.await_dial(connection, forwarder, Vec::new())),
            );
        }
        address.map_or((None, None), |address| {
            let (dial, way) = self.dial(forwarder, vec![address]);
            (Some(dial), Some(way))
        })
    }

    /// The way of a dial that runs to these addresses of `peer`.
    fn running_dial(&self, peer: PeerId, addresses: &[Multiaddr]) -> Option<DialedWay> {
        let is_same = |dial: &&Dialing| dial.peer == peer && dial.addresses == addresses;
        let dial = self.dialing.values().find(is_same)?;
        Some(dial.way.clone())
    }

    /// A new dial to `peer`, and its way.
    fn dial(&mut self, peer: PeerId, addresses: Vec<Multiaddr>) -> (DialOpts, DialedWay) {
        let dial = DialOpts::peer_id(peer)
            .addresses(addresses.clone())
            // Another connection to the peer may be one that offers nothing.
            .condition(PeerCondition::Always)
            .build();
        let way = self.await_dial(dial.connection_id(), peer, addresses);
        (dial, way)
    }

    /// The way that `connection` to `peer` gives once it is ready.
    fn await_dial(
        &mut self,
        connection: ConnectionId,
        peer: PeerId,
        addresses: Vec<Multiaddr>,
    ) -> DialedWay {
        let (found, way) = oneshot::channel();
        let way = way.shared();
        let dialing = Dialing {
            peer,
            addresses,
            found,
            way: way.clone(),
        };
        self.dialing.insert(connection, dialing);
        way
    }

    /// Does `work` on the swarm of this instance. A round of hole punching is for the public
    /// network alone, whose node starts it itself, so here it only ends.
    pub(crate) fn perform<B: NetworkBehaviour>(
        &mut self,
        work: LinkWork,
        swarm: &mut Swarm<B>,
        bulk: impl FnOnce(&mut B) -> &mut BulkBehaviour,
    ) {
        match work {
            LinkWork::Meet(meeting) => self.meeting_ended(meeting.peer),
            LinkWork::Open(peer, connection) => {
                bulk(swarm.behaviour_mut()).open_stream(peer, connection, blocks_protocol());
            }
            LinkWork::Dial(dials) => {
                for dial in dials {
                    let connection = dial.connection_id();
                    if let Err(error) = swarm.dial(dial) {
                        tracing::debug!(%error, "dial of a pull not started");
                        self.dial_ended(connection);
                    }
                }
            }
        }
    }

    /// Takes the answer to a stream that a pull asked for, and gives every other event back.
    pub(crate) fn take(&mut self, event: BulkEvent) -> Option<BulkEvent> {
        match event {
            BulkEvent::Opened(stream) if *stream.protocol() == blocks_protocol() => {
                self.sources.opened(stream);
            }
            BulkEvent::OpenFailed {
                connection_id,
                protocol,
                failure,
                ..
            } if protocol == blocks_protocol() => self.sources.open_failed(connection_id, failure),
            event => return Some(event),
        }
        None
    }
}

#[cfg(test)]
impl PullLinks {
    /// What a pull holds that waits for the round of hole punching with `peer`.
    pub(crate) fn waiting(&mut self, peer: PeerId) -> oneshot::Receiver<DirectSource> {
        let (met, meets) = oneshot::channel();
        self.meeting.entry(peer).or_default().push(met);
        meets
    }
}

#[cfg(test)]
mod tests;
