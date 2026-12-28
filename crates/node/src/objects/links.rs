// SPDX-License-Identifier: AGPL-3.0-only
//! What one swarm loop does for the pulls of its network: it dials the nodes that a pull names,
//! opens its streams, and says which connections can carry them.
//!
//! A connection is a way to its peer once the other end offers the block protocol. On the public
//! network that is after both proofs of work: the dialer hears of it with the answer to its own
//! proof (ADR 0034 section 2.4).
//!
//! A pull gets the ways to its nodes at once. A stream to a node that is dialed waits for that
//! dial alone, so no dead address holds back a node that is connected.

use std::collections::{HashMap, HashSet};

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
    bulk::{BulkBehaviour, BulkEvent, BulkStream, OpenFailure},
};
use tokio::sync::{mpsc, oneshot};

use super::sources::{DirectSource, PullSources};
use crate::config::PeerAddr;

/// What a pull asks a swarm loop for: the ways to these nodes.
struct Reach {
    peers: Vec<PeerAddr>,
    ways: oneshot::Sender<Vec<NodeWay>>,
}

/// The way from the pulls to one swarm loop.
#[derive(Clone)]
pub(super) struct LinkSender(mpsc::UnboundedSender<Reach>);

impl LinkSender {
    /// The ways to `peers`, the open connections first; none at all when the loop ended.
    pub(super) async fn reach(self, peers: Vec<PeerAddr>) -> Vec<NodeWay> {
        let (ways, reached) = oneshot::channel();
        // A loop that ended drops the question, and so the answer.
        let _ = self.0.send(Reach { peers, ways });
        reached.await.unwrap_or_default()
    }
}

/// The way to one node of an order.
#[derive(Debug)]
pub(super) enum NodeWay {
    /// Over an open connection.
    Open(DirectSource),
    /// Over the connection that the loop dials.
    Dialed {
        peer: PeerId,
        streams: usize,
        way: DialedWay,
    },
}

/// The way that a dial gives, or an error when it ends without one.
type DialedWay = Shared<oneshot::Receiver<DirectSource>>;

impl BlockSource for NodeWay {
    type Stream = BulkStream;

    fn peer(&self) -> PeerId {
        match self {
            Self::Open(source) => source.peer(),
            Self::Dialed { peer, .. } => *peer,
        }
    }

    fn streams(&self) -> usize {
        match self {
            Self::Open(source) => source.streams(),
            Self::Dialed { streams, .. } => *streams,
        }
    }

    /// A dial that gives no way is [`OpenFailure::Relayed`]: the node has no direct connection,
    /// nothing was sent to it, and a download leaves it out.
    async fn open(&self) -> Result<BulkStream, OpenFailure> {
        match self {
            Self::Open(source) => source.open().await,
            Self::Dialed { way, .. } => match way.clone().await {
                Ok(source) => source.open().await,
                Err(_) => Err(OpenFailure::Relayed),
            },
        }
    }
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
}

/// The connections of one instance for its pulls.
pub(crate) struct PullLinks {
    sources: PullSources,
    /// The connections whose other end does not offer the block protocol yet.
    new: HashMap<ConnectionId, (PeerId, ConnectedPoint)>,
    /// The nodes that a private network may pull from; `None` on the public one.
    listed: Option<HashSet<PeerId>>,
    ask: mpsc::UnboundedSender<Reach>,
    asked: mpsc::UnboundedReceiver<Reach>,
    dialing: HashMap<ConnectionId, Dialing>,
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
            ask,
            asked,
            dialing: HashMap::new(),
        }
    }

    /// Where the pulls of this network ask.
    pub(super) fn sender(&self) -> LinkSender {
        LinkSender(self.ask.clone())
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

    /// Waits until a pull needs something. Nothing is lost when this is dropped.
    pub(crate) async fn next_work(&mut self) -> LinkWork {
        tokio::select! {
            (peer, connection) = self.sources.next_open() => LinkWork::Open(peer, connection),
            // This end holds a sender, so the channel never closes.
            Some(reach) = self.asked.recv() => LinkWork::Dial(self.begin(reach)),
        }
    }

    /// Answers `reach` with the ways to its nodes, and gives the dials for those that no
    /// connection and no dial to the same addresses leads to, one for each node.
    fn begin(&mut self, reach: Reach) -> Vec<DialOpts> {
        let mut addresses: HashMap<PeerId, Vec<_>> = HashMap::new();
        for PeerAddr { addr, peer_id } in reach.peers {
            if self
                .listed
                .as_ref()
                .is_none_or(|listed| listed.contains(&peer_id))
            {
                addresses.entry(peer_id).or_default().push(addr);
            }
        }
        let peers: Vec<PeerId> = addresses.keys().copied().collect();
        let open = self.sources.of(&peers);
        addresses.retain(|peer, _| open.iter().all(|way| way.peer() != *peer));
        let mut ways: Vec<NodeWay> = open.into_iter().map(NodeWay::Open).collect();
        let mut dials = Vec::new();
        for (peer, addresses) in addresses {
            let way = self.running_dial(peer, &addresses).unwrap_or_else(|| {
                let (dial, way) = self.dial(peer, addresses);
                dials.push(dial);
                way
            });
            let streams = self.sources.streams();
            ways.push(NodeWay::Dialed { peer, streams, way });
        }
        // A pull that ended meanwhile drops the ways.
        let _ = reach.ways.send(ways);
        dials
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
        let (found, way) = oneshot::channel();
        let way = way.shared();
        let dialing = Dialing {
            peer,
            addresses,
            found,
            way: way.clone(),
        };
        self.dialing.insert(dial.connection_id(), dialing);
        (dial, way)
    }

    /// Does `work` on the swarm of this instance.
    pub(crate) fn perform<B: NetworkBehaviour>(
        &mut self,
        work: LinkWork,
        swarm: &mut Swarm<B>,
        bulk: impl FnOnce(&mut B) -> &mut BulkBehaviour,
    ) {
        match work {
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
mod tests;
