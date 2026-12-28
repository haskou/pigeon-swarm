// SPDX-License-Identifier: AGPL-3.0-only
//! The target of one running instance (ADR 0040 section 2.6): it takes the streams that a
//! forwarder opens on a link of this node, and serves the requester at the far end of each.
//!
//! A link can carry both roles of this node, and only the frame says which one a stream is
//! for. So the target reads it, gives its place back when the frame is a request, and hands
//! the request to the forwarder.

use std::{
    collections::HashSet,
    future::Future,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Instant,
};

use libp2p::{PeerId, swarm::ConnectionId};
use pigeon_net::{
    bulk::{BulkEvent, BulkStream},
    forwarding::{HopReadError, InnerStream, PathJudge, answer_hop, protocol, read_hop},
};
use pigeon_proto::member_forwarding::{HopCode, HopFrame, HopKind, PATH_PROOF_BYTES};
use tokio::{task::JoinSet, time::timeout};

use super::{
    Delivery, Forwarder, OwnEnd, TargetAdmission,
    carrier::{Carrier, answer_and_close, refuse_unread},
};
use crate::node_proof::ConnectionClass;

/// What answers the block protocol for the peers at the far end of a path.
pub(crate) trait ServesPaths: Send + 'static {
    /// Answers the requests on `channel`, which proved `requester`, until it ends.
    fn serve(
        self,
        requester: PeerId,
        channel: InnerStream<BulkStream>,
    ) -> impl Future<Output = ()> + Send;
}

/// The target of one instance.
pub(crate) struct Target {
    admission: Arc<Mutex<TargetAdmission>>,
    end: OwnEnd,
    /// Ends every path when the instance ends.
    paths: JoinSet<()>,
}

impl Target {
    /// This node as `end`, without a link. Its owner lists the peers `listed`.
    pub(crate) fn new(end: OwnEnd, listed: HashSet<PeerId>) -> Self {
        let admission = TargetAdmission::new(&end.limits, listed);
        Self {
            admission: Arc::new(Mutex::new(admission)),
            end,
            paths: JoinSet::new(),
        }
    }

    /// `connection` is a link from now on, if there is a place for one more.
    pub(crate) fn link_opened(&self, connection: ConnectionId) -> bool {
        lock(&self.admission).link_opened(connection)
    }

    /// `connection` is no link any more.
    pub(crate) fn link_closed(&self, connection: ConnectionId) {
        lock(&self.admission).link_closed(connection);
    }

    /// Takes the event of a stream that a forwarder opened on a link, and gives every other
    /// event back. `class` gives the class of a connection of the public network, and `server`
    /// answers on the path; a node without objects has none and takes no path.
    pub(crate) fn take(
        &mut self,
        event: BulkEvent,
        forwarder: &Forwarder,
        class: impl FnOnce(ConnectionId) -> Option<ConnectionClass>,
        server: Option<impl ServesPaths>,
    ) -> Option<BulkEvent> {
        let (stream, has_stream) = match event {
            BulkEvent::Inbound(stream) if self.is_on_a_link(&stream) => (stream, true),
            BulkEvent::Full(stream) if self.is_on_a_link(&stream) => (stream, false),
            event => return Some(event),
        };
        while self.paths.try_join_next().is_some() {}
        let link = stream.connection_id();
        // Only a connection that carries paths has one.
        let carrier = forwarder.carrier(link, class(link))?;
        let place = if has_stream {
            lock(&self.admission).arrive(link, Instant::now())
        } else {
            Err(HopCode::TargetUnavailable)
        };
        match place {
            Ok(delivery) => {
                let arrival = Arrival {
                    admission: Arc::clone(&self.admission),
                    end: self.end.clone(),
                    delivery,
                };
                self.paths.spawn(arrival.receive(stream, carrier, server));
            }
            Err(code) => {
                let within = self.end.limits.handshake();
                self.paths.spawn(refuse_unread(stream, code, within));
            }
        }
        None
    }

    fn is_on_a_link(&self, stream: &BulkStream) -> bool {
        *stream.protocol() == protocol() && lock(&self.admission).is_link(stream.connection_id())
    }
}

#[cfg(test)]
impl Target {
    /// The connections that are links now.
    pub(crate) fn links(&self) -> impl Iterator<Item = ConnectionId> + use<> {
        let links: Vec<_> = lock(&self.admission).links().collect();
        links.into_iter()
    }

    /// As [`TargetAdmission::arrive`].
    pub(crate) fn arrive(
        &self,
        connection: ConnectionId,
        now: Instant,
    ) -> Result<Delivery, HopCode> {
        lock(&self.admission).arrive(connection, now)
    }
}

fn lock(admission: &Mutex<TargetAdmission>) -> MutexGuard<'_, TargetAdmission> {
    admission.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A stream on a link, with its place.
struct Arrival {
    admission: Arc<Mutex<TargetAdmission>>,
    end: OwnEnd,
    delivery: Delivery,
}

impl Arrival {
    /// Reads the frame and does what it says, to the end of the stream.
    async fn receive(
        self,
        mut stream: BulkStream,
        forwarder: Carrier,
        server: Option<impl ServesPaths>,
    ) {
        let within = self.end.limits.handshake();
        let refusal = match read_hop(&mut stream, within).await {
            Ok(frame) if frame.kind == HopKind::Request => {
                drop(self);
                return forwarder.answer(stream, frame).await;
            }
            Ok(frame) => match (server, self.named(frame)) {
                (Some(server), Ok(path)) => return path.serve(stream, server).await,
                (None, _) => HopCode::TargetUnavailable,
                (_, Err(code)) => code,
            },
            Err(HopReadError::Refused(error)) => HopCode::from(error),
            // Nobody waits for an answer.
            Err(HopReadError::TimedOut | HopReadError::Interrupted(_)) => return,
        };
        let _ = timeout(within, answer_and_close(&mut stream, refusal)).await;
    }

    /// The path that `frame` announces, for the requester that it names.
    fn named(mut self, frame: HopFrame) -> Result<NamedPath, HopCode> {
        let requester = lock(&self.admission).named(&mut self.delivery, &frame)?;
        let gate = PathGate {
            admission: self.admission,
            end: self.end,
            delivery: Mutex::new(self.delivery),
        };
        Ok(NamedPath {
            gate,
            requester,
            frame,
        })
    }
}

/// A path that this node takes for the requester that its forwarder named.
struct NamedPath {
    gate: PathGate,
    requester: PeerId,
    frame: HopFrame,
}

impl NamedPath {
    /// Answers the forwarder, opens the inner channel and serves there. The path keeps its
    /// place until that ends.
    async fn serve(self, mut stream: BulkStream, server: impl ServesPaths) {
        let within = self.gate.end.limits.handshake();
        let told = timeout(within, answer_hop(&mut stream, HopCode::Ok)).await;
        if !matches!(told, Ok(Ok(()))) {
            return;
        }
        let inner = &self.gate.end.inner;
        let channel = inner.accept(stream, &self.requester, self.frame.inner, &self.gate);
        if let Ok(channel) = channel.await {
            server.serve(self.requester, channel).await;
        }
    }
}

/// The gate of this node for the requester of one path: what the network asks of a node, and
/// then room for a path of the peer that the handshake proved.
struct PathGate {
    admission: Arc<Mutex<TargetAdmission>>,
    end: OwnEnd,
    delivery: Mutex<Delivery>,
}

impl PathJudge for PathGate {
    fn admits_key(&self, proven: &PeerId) -> bool {
        self.end.judge.admits_key(proven)
    }

    fn admits(&self, proven: &PeerId, proof: Option<&[u8; PATH_PROOF_BYTES]>) -> bool {
        let mut delivery = self.delivery.lock().unwrap_or_else(PoisonError::into_inner);
        self.end.judge.admits(proven, proof) && lock(&self.admission).proven(&mut delivery, *proven)
    }
}

#[cfg(test)]
mod tests;
