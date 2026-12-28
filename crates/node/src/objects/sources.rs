// SPDX-License-Identifier: AGPL-3.0-only
//! The connections of one instance that a pull may use. The swarm loop reports each connection
//! and opens the streams that a pull asks for.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    future::{Future, pending},
};

use libp2p::{PeerId, core::ConnectedPoint, futures::future::Either, swarm::ConnectionId};
use pigeon_net::{
    blocks::BlockSource,
    bulk::{BulkStream, OpenFailure},
    forwarding::ForwardedStream,
};
use tokio::sync::{mpsc, oneshot};

use crate::connection_gate::ConnectionPath;

/// What the swarm loop answers to a pull that asked for a stream.
type Answer = oneshot::Sender<Result<BulkStream, OpenFailure>>;

/// A stream that a pull asks for.
struct Wanted {
    peer: PeerId,
    connection: ConnectionId,
    answer: Answer,
}

/// The open connections of an instance, and the streams that a pull waits for.
pub(crate) struct PullSources {
    /// The streams that one connection carries at once.
    streams: usize,
    connections: HashMap<ConnectionId, PeerId>,
    /// The streams that the swarm was asked for, in their order.
    waiting: HashMap<ConnectionId, VecDeque<Answer>>,
    ask: mpsc::UnboundedSender<Wanted>,
    asked: mpsc::UnboundedReceiver<Wanted>,
}

impl PullSources {
    /// An instance without a connection, whose connections carry `streams` streams at once.
    pub(crate) fn new(streams: usize) -> Self {
        let (ask, asked) = mpsc::unbounded_channel();
        Self {
            streams,
            connections: HashMap::new(),
            waiting: HashMap::new(),
            ask,
            asked,
        }
    }

    /// A connection to `peer` may carry streams from now on. One through a relay carries no
    /// object, so it is no way to its peer.
    pub(crate) fn connected(
        &mut self,
        connection: ConnectionId,
        peer: PeerId,
        endpoint: &ConnectedPoint,
    ) {
        if ConnectionPath::at(endpoint) == ConnectionPath::Direct {
            self.connections.insert(connection, peer);
        }
    }

    /// A connection ended. The swarm says nothing about the streams that it was asked for there,
    /// so they are failed here.
    pub(crate) fn closed(&mut self, connection: ConnectionId) {
        self.connections.remove(&connection);
        for answer in self.waiting.remove(&connection).into_iter().flatten() {
            // A pull that ended meanwhile waits for no answer.
            let _ = answer.send(Err(OpenFailure::Failed));
        }
    }

    /// The streams that one connection carries at once.
    pub(super) const fn streams(&self) -> usize {
        self.streams
    }

    /// The peers with a direct connection.
    pub(super) fn peers(&self) -> HashSet<PeerId> {
        self.connections.values().copied().collect()
    }

    /// The ways to `peers`: each direct connection to one of them.
    pub(crate) fn of(&self, peers: &[PeerId]) -> Vec<DirectSource> {
        self.connections
            .iter()
            .filter(|(_, peer)| peers.contains(peer))
            .map(|(connection, peer)| DirectSource {
                peer: *peer,
                connection: *connection,
                streams: self.streams,
                ask: self.ask.clone(),
            })
            .collect()
    }

    /// Waits for a pull that needs a stream, and says where to open it. A pull may still have the
    /// way of a connection that ended: it hears so at once.
    pub(crate) async fn next_open(&mut self) -> (PeerId, ConnectionId) {
        while let Some(wanted) = self.asked.recv().await {
            if self.connections.contains_key(&wanted.connection) {
                let waiting = self.waiting.entry(wanted.connection).or_default();
                waiting.push_back(wanted.answer);
                return (wanted.peer, wanted.connection);
            }
            let _ = wanted.answer.send(Err(OpenFailure::Failed));
        }
        // This end holds a sender, so the channel never closes.
        pending().await
    }

    /// The swarm opened a stream of the block protocol.
    pub(crate) fn opened(&mut self, stream: BulkStream) {
        self.answer(stream.connection_id(), Ok(stream));
    }

    /// The swarm could not open a stream of the block protocol.
    pub(crate) fn open_failed(&mut self, connection: ConnectionId, failure: OpenFailure) {
        self.answer(connection, Err(failure));
    }

    fn answer(&mut self, connection: ConnectionId, answer: Result<BulkStream, OpenFailure>) {
        let waiting = self.waiting.get_mut(&connection);
        if let Some(first) = waiting.and_then(VecDeque::pop_front) {
            // A pull that ended meanwhile drops the stream.
            let _ = first.send(answer);
        }
    }
}

/// The way to one node over one direct connection.
#[derive(Clone, Debug)]
pub(crate) struct DirectSource {
    peer: PeerId,
    connection: ConnectionId,
    streams: usize,
    ask: mpsc::UnboundedSender<Wanted>,
}

impl DirectSource {
    /// The connection.
    pub(crate) const fn connection(&self) -> ConnectionId {
        self.connection
    }
}

impl BlockSource for DirectSource {
    type Stream = BulkStream;

    fn peer(&self) -> PeerId {
        self.peer
    }

    fn streams(&self) -> usize {
        self.streams
    }

    fn open(&self) -> impl Future<Output = Result<BulkStream, OpenFailure>> + Send {
        let (answer, opened) = oneshot::channel();
        let wanted = Wanted {
            peer: self.peer,
            connection: self.connection,
            answer,
        };
        // A swarm loop that ended drops the question, and so the answer.
        let _ = self.ask.send(wanted);
        async move { opened.await.unwrap_or(Err(OpenFailure::Failed)) }
    }
}

/// A stream to a node: on a connection to it, or on a path through another node.
pub(super) type WayStream = Either<BulkStream, ForwardedStream<BulkStream>>;

#[cfg(test)]
mod tests;
