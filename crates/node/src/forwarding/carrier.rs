// SPDX-License-Identifier: AGPL-3.0-only
//! The forwarder of one running instance (ADR 0040): it takes the streams that the
//! swarm loop hands it and carries each path in a task of its own.
//!
//! [`Forwarder`] stays in the loop. It knows the connections, opens the hops on the
//! connections that the tasks name, and never waits. It dials nobody: a target without a
//! link is unavailable. A path has its place from the moment its stream is negotiated
//! until its task ends, and every wait of a task has a limit.
//!
//! The first hop of a path of this node itself takes the same way as the second hop of a
//! path of others ([`FirstHops`]). Both have one protocol, maybe on one connection, and
//! the swarm does not say which request a stream answers: only one queue for both keeps
//! the path of one peer from going to another.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use libp2p::{
    Multiaddr, PeerId,
    core::ConnectedPoint,
    futures::{AsyncReadExt as _, AsyncWriteExt as _},
    swarm::ConnectionId,
};
use pigeon_net::{
    bulk::{BulkBehaviour, BulkEvent, BulkStream, OpenFailure},
    forwarding::{
        HopReadError, PathMeter, PathNetwork, answer_hop, ask_hop, join, protocol, read_hop,
    },
};
use pigeon_proto::member_forwarding::{HOP_FRAME_BYTES, HopCode, HopFrame, HopKind};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::timeout,
};

use super::{ForwarderAdmission, Forwarding, Links, Place, offers_paths};
use crate::{
    connection_gate::{ConnectionPath, OpenedBy, PrefixLengths},
    node_proof::ConnectionClass,
    relay::admission::Reservations,
};

/// What the forwarder of one instance did since the start, for the node status (ADR
/// 0040 section 2.11). Each copy shows the same numbers.
#[derive(Clone, Debug, Default)]
pub struct ForwardingCounts {
    bytes: Arc<AtomicU64>,
    refused: Arc<AtomicU64>,
}

impl ForwardingCounts {
    /// The bytes that were written to a second hop, both directions together.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }

    /// The requests that were refused because the switch is off.
    #[must_use]
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
impl ForwardingCounts {
    /// Counts that stand at these numbers.
    pub(crate) fn of(bytes: u64, refused: u64) -> Self {
        Self {
            bytes: Arc::new(bytes.into()),
            refused: Arc::new(refused.into()),
        }
    }
}

/// Where the links of an instance come from.
pub enum LinkSource {
    /// The connections with a live reservation at the relay of this node.
    Reservations(Reservations),
    /// The connections that a peer dialed, those of the listed peers first.
    Dialed(HashSet<PeerId>),
}

/// What the loop and the tasks of one instance share.
struct Shared {
    admission: ForwarderAdmission,
    links: Links,
    /// On the public network the links are read from here at each request.
    reserved: Option<Reservations>,
}

impl Shared {
    /// The link on which the second hop for `frame` opens.
    fn request(
        &mut self,
        place: &mut Place,
        frame: &HopFrame,
        own: &PeerId,
    ) -> Result<ConnectionId, HopCode> {
        if let Some(reserved) = &self.reserved {
            self.links = Links::new(PathNetwork::Public, HashSet::new());
            for (connection, peer) in reserved.live() {
                self.links.add(connection, peer);
            }
        }
        self.admission.request(place, frame, own, &self.links)
    }
}

/// A path asks the loop for a stream: that of its second hop, or that of its first hop when
/// this node is its requester.
pub struct SecondHop {
    connection: ConnectionId,
    answer: oneshot::Sender<BulkStream>,
}

/// Opens the first hop of the paths of this node, in the queue of the second hops.
#[derive(Clone)]
pub(crate) struct FirstHops(mpsc::Sender<SecondHop>);

impl FirstHops {
    /// A stream for a path to the forwarder at the other end of `connection`.
    pub(crate) async fn open(&self, connection: ConnectionId) -> Result<BulkStream, OpenFailure> {
        ask_loop(&self.0, connection)
            .await
            .ok_or(OpenFailure::Failed)
    }
}

/// Asks the loop for a stream on `connection`. `None` when it does not open.
async fn ask_loop(
    asking: &mpsc::Sender<SecondHop>,
    connection: ConnectionId,
) -> Option<BulkStream> {
    let (answer, opened) = oneshot::channel();
    let hop = SecondHop { connection, answer };
    asking.send(hop).await.ok()?;
    opened.await.ok()
}

/// A connection that may carry paths.
struct Hop {
    peer: PeerId,
    path: ConnectionPath,
    /// Where the other end is.
    address: Multiaddr,
}

/// The forwarder of one instance.
pub struct Forwarder {
    forwarding: Forwarding,
    own: PeerId,
    shared: Arc<Mutex<Shared>>,
    counts: ForwardingCounts,
    hops: HashMap<ConnectionId, Hop>,
    /// The links that were told to stay open.
    kept: HashSet<ConnectionId>,
    asking: mpsc::Sender<SecondHop>,
    asked: mpsc::Receiver<SecondHop>,
    /// The paths that wait for a stream on a connection, in the order they asked. A
    /// connection gives one answer to each, or ends.
    opening: HashMap<ConnectionId, VecDeque<oneshot::Sender<BulkStream>>>,
    /// Ends every path when the instance ends.
    paths: JoinSet<()>,
}

impl Forwarder {
    /// The forwarder of the node `own` in one instance, with no path and the bytes of
    /// the day full. `prefixes` cuts an address to its source.
    #[must_use]
    pub fn new(
        forwarding: Forwarding,
        own: PeerId,
        prefixes: PrefixLengths,
        links: LinkSource,
    ) -> Self {
        let network = forwarding.limits.settings().network;
        let (listed, reserved) = match links {
            LinkSource::Reservations(reserved) => (HashSet::new(), Some(reserved)),
            LinkSource::Dialed(listed) => (listed, None),
        };
        let admission = ForwarderAdmission::new(
            &forwarding.limits,
            prefixes,
            forwarding.is_on,
            Instant::now(),
        );
        // A path of others asks once, so there is room for each at once. The own paths of this
        // node wait when there is none, and the loop makes room without waiting for anybody.
        let most_paths = forwarding.limits.settings().max_paths;
        let (asking, asked) = mpsc::channel(usize::try_from(most_paths).unwrap_or(1));
        Self {
            forwarding,
            own,
            shared: Arc::new(Mutex::new(Shared {
                admission,
                links: Links::new(network, listed),
                reserved,
            })),
            counts: ForwardingCounts::default(),
            hops: HashMap::new(),
            kept: HashSet::new(),
            asking,
            asked,
            opening: HashMap::new(),
            paths: JoinSet::new(),
        }
    }

    /// The reservations that this forwarder reads its links from.
    #[cfg(test)]
    pub(crate) fn reserved(&self) -> Reservations {
        let shared = lock(&self.shared);
        shared.reserved.clone().unwrap_or_default()
    }

    /// Where the own paths of this node get their first hop.
    pub(crate) fn first_hops(&self) -> FirstHops {
        FirstHops(self.asking.clone())
    }

    /// What answers a request that comes on `connection`, of the class `class`. `None` when
    /// that connection carries no paths.
    pub(crate) fn carrier(
        &self,
        connection: ConnectionId,
        class: Option<ConnectionClass>,
    ) -> Option<Carrier> {
        if !self.is_hop(connection, class) {
            return None;
        }
        let hop = self.hops.get(&connection)?;
        Some(Carrier {
            shared: Arc::clone(&self.shared),
            asking: self.asking.clone(),
            forwarding: self.forwarding,
            own: self.own,
            counts: self.counts.clone(),
            address: hop.address.clone(),
        })
    }

    /// What this forwarder counts for the node status.
    #[must_use]
    pub fn counts(&self) -> ForwardingCounts {
        self.counts.clone()
    }

    /// The connection `connection` to `peer` is up.
    pub fn connected(
        &mut self,
        connection: ConnectionId,
        peer: PeerId,
        endpoint: &ConnectedPoint,
        bulk: &mut BulkBehaviour,
    ) {
        let (path, address) = match endpoint {
            ConnectedPoint::Dialer { address, .. } => (ConnectionPath::outbound(address), address),
            ConnectedPoint::Listener {
                local_addr,
                send_back_addr,
            } => (ConnectionPath::inbound(local_addr), send_back_addr),
        };
        let hop = Hop {
            peer,
            path,
            address: address.clone(),
        };
        self.hops.insert(connection, hop);
        // A reservation is a link of its own and keeps its connection open by itself.
        let mut shared = lock(&self.shared);
        if shared.reserved.is_none() && matches!(OpenedBy::of(endpoint), OpenedBy::Peer { .. }) {
            shared.links.add(connection, peer);
        }
        drop(shared);
        self.keep_links_open(bulk);
    }

    /// The connection `connection` is gone, and with it the streams it was asked for.
    pub fn closed(&mut self, connection: ConnectionId, bulk: &mut BulkBehaviour) {
        self.hops.remove(&connection);
        self.kept.remove(&connection);
        self.opening.remove(&connection);
        lock(&self.shared).links.remove(connection);
        self.keep_links_open(bulk);
    }

    /// Leaves the links of a private network out of the idle timeout, and gives back to
    /// it a connection that lost its place. A node that does not forward keeps none.
    fn keep_links_open(&mut self, bulk: &mut BulkBehaviour) {
        let shared = lock(&self.shared);
        if !self.forwarding.is_on || shared.reserved.is_some() {
            return;
        }
        let links: HashSet<_> = shared.links.links().map(|(link, _)| link).collect();
        drop(shared);
        for changed in self.kept.symmetric_difference(&links) {
            if let Some(hop) = self.hops.get(changed) {
                bulk.keep_open(hop.peer, *changed, links.contains(changed));
            }
        }
        self.kept = links;
    }

    /// Whether `connection`, of the class `class`, carries paths.
    fn is_hop(&self, connection: ConnectionId, class: Option<ConnectionClass>) -> bool {
        let network = self.forwarding.limits.settings().network;
        let hop = self.hops.get(&connection);
        hop.is_some_and(|hop| offers_paths(network, hop.path, class))
    }

    /// Takes one event of the bulk streams. `class` gives the class of a connection of
    /// the public network.
    pub fn on_bulk_event(
        &mut self,
        event: BulkEvent,
        class: impl FnOnce(ConnectionId) -> Option<ConnectionClass>,
    ) {
        match event {
            BulkEvent::Inbound(stream) => {
                let class = class(stream.connection_id());
                self.arrived(stream, true, class);
            }
            BulkEvent::Full(stream) => {
                let class = class(stream.connection_id());
                self.arrived(stream, false, class);
            }
            BulkEvent::Opened(stream) => {
                if let Some(path) = self.next_opening(stream.connection_id()) {
                    // A path that waits no more drops the stream.
                    let _ = path.send(stream);
                }
            }
            // The path learns it when its sender goes.
            BulkEvent::OpenFailed { connection_id, .. } => drop(self.next_opening(connection_id)),
        }
    }

    fn next_opening(&mut self, connection: ConnectionId) -> Option<oneshot::Sender<BulkStream>> {
        self.opening.get_mut(&connection)?.pop_front()
    }

    /// A requester opened `stream`. Without a bulk stream of its connection it is only
    /// told so.
    fn arrived(&mut self, stream: BulkStream, has_stream: bool, class: Option<ConnectionClass>) {
        while self.paths.try_join_next().is_some() {}
        let Some(carrier) = self.carrier(stream.connection_id(), class) else {
            return;
        };
        let within = self.forwarding.limits.handshake();
        let place = if self.forwarding.is_on && !has_stream {
            Err(HopCode::Busy)
        } else {
            carrier.place(stream.peer())
        };
        match place {
            Ok(place) => {
                self.paths.spawn(carrier.path(place).carry(stream));
            }
            Err(code) => {
                self.paths.spawn(refuse_unread(stream, code, within));
            }
        }
    }

    /// The next path that asks for a hop. It waits for ever when there is none.
    pub async fn next_second_hop(&mut self) -> Option<SecondHop> {
        self.asked.recv().await
    }

    /// Opens the stream that a path asked for, on the connection that it named and on no
    /// other. `class` is the class of that connection on the public network.
    pub fn open(
        &mut self,
        hop: SecondHop,
        class: Option<ConnectionClass>,
        bulk: &mut BulkBehaviour,
    ) {
        let SecondHop { connection, answer } = hop;
        if !self.is_hop(connection, class) {
            return;
        }
        if let Some(target) = self.hops.get(&connection) {
            bulk.open_stream(target.peer, connection, protocol());
            self.opening
                .entry(connection)
                .or_default()
                .push_back(answer);
        }
    }
}

impl SecondHop {
    /// The connection that the stream opens on.
    #[must_use]
    pub const fn connection(&self) -> ConnectionId {
        self.connection
    }
}

fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the task of a request needs of the forwarder.
pub(crate) struct Carrier {
    shared: Arc<Mutex<Shared>>,
    asking: mpsc::Sender<SecondHop>,
    forwarding: Forwarding,
    own: PeerId,
    counts: ForwardingCounts,
    /// Where the requester is.
    address: Multiaddr,
}

impl Carrier {
    /// The place of a path that `requester` asks for.
    fn place(&self, requester: PeerId) -> Result<Place, HopCode> {
        let mut shared = lock(&self.shared);
        let now = Instant::now();
        let place = shared.admission.arrive(requester, &self.address, now);
        let refused = shared.admission.refused();
        self.counts.refused.store(refused, Ordering::Relaxed);
        place
    }

    fn path(self, place: Place) -> Path {
        Path {
            shared: self.shared,
            asking: self.asking,
            forwarding: self.forwarding,
            own: self.own,
            forwarded: self.counts.bytes,
            place,
        }
    }

    /// Answers the request `frame`, which the target of this node read already, to the end of
    /// its path.
    pub(crate) async fn answer(self, mut stream: BulkStream, frame: HopFrame) {
        match self.place(stream.peer()) {
            Ok(place) => self.path(place).carry_request(stream, Ok(frame)).await,
            Err(code) => {
                let within = self.forwarding.limits.handshake();
                let _ = timeout(within, answer_and_close(&mut stream, code)).await;
            }
        }
    }
}

/// One path, from its place to its end.
struct Path {
    shared: Arc<Mutex<Shared>>,
    asking: mpsc::Sender<SecondHop>,
    forwarding: Forwarding,
    own: PeerId,
    forwarded: Arc<AtomicU64>,
    place: Place,
}

impl Path {
    /// Reads the frame of the requester and carries the path that it asks for.
    async fn carry(self, mut requester: BulkStream) {
        let within = self.forwarding.limits.handshake();
        let request = match read_hop(&mut requester, within).await {
            Ok(frame) => Ok(frame),
            Err(HopReadError::Refused(error)) => Err(HopCode::from(error)),
            // Nobody waits for an answer.
            Err(HopReadError::TimedOut | HopReadError::Interrupted(_)) => return,
        };
        self.carry_request(requester, request).await;
    }

    /// Opens the second hop for `request` and copies until the path ends.
    async fn carry_request(
        mut self,
        mut requester: BulkStream,
        request: Result<HopFrame, HopCode>,
    ) {
        let within = self.forwarding.limits.handshake();
        let answer = match request {
            Ok(frame) => self.second_hop(&frame).await,
            Err(code) => Err(code),
        };
        match answer {
            Ok(target) => {
                let told = timeout(within, answer_hop(&mut requester, HopCode::Ok)).await;
                if matches!(told, Ok(Ok(()))) {
                    let limits = self.forwarding.limits.of_a_path();
                    let end = join(requester, target, &limits, &mut self).await;
                    tracing::debug!(?end, "a forwarded path ended");
                }
            }
            Err(code) => {
                // The requester may ask again as soon as it has the answer, so the place
                // is free before that.
                drop(self);
                let _ = timeout(within, answer_and_close(&mut requester, code)).await;
            }
        }
    }

    /// The stream to the target that `frame` names, once the target took the path.
    async fn second_hop(&mut self, frame: &HopFrame) -> Result<BulkStream, HopCode> {
        let connection = lock(&self.shared).request(&mut self.place, frame, &self.own)?;
        let requester = self.place.requester().to_bytes();
        let delivery = HopFrame {
            kind: HopKind::Delivery,
            inner: frame.inner,
            peer: requester.try_into().map_err(|_| HopCode::Malformed)?,
        };
        let within = self.forwarding.limits.handshake();
        let asked = async {
            let mut target = ask_loop(&self.asking, connection).await?;
            let code = ask_hop(&mut target, &delivery, within).await.ok()?;
            (code == HopCode::Ok).then_some(target)
        };
        let target = timeout(within, asked).await.ok().flatten();
        target.ok_or(HopCode::TargetUnavailable)
    }
}

impl PathMeter for Path {
    fn take(&mut self, wanted: u64) -> u64 {
        lock(&self.shared)
            .admission
            .carry(&self.place, wanted, Instant::now())
    }

    fn passed_on(&mut self, bytes: u64) {
        self.forwarded.fetch_add(bytes, Ordering::Relaxed);
    }
}

/// Sends `code` as the last byte of this end.
pub(super) async fn answer_and_close(
    stream: &mut BulkStream,
    code: HopCode,
) -> std::io::Result<()> {
    answer_hop(stream, code).await?;
    stream.close().await
}

/// Refuses a stream before its frame is looked at. The 40 bytes that its opener is
/// sending are taken and thrown away: a stream that is dropped under them could take
/// the answer with it.
pub(super) async fn refuse_unread(mut stream: BulkStream, code: HopCode, within: Duration) {
    let refusal = async {
        answer_and_close(&mut stream, code).await?;
        stream.read_exact(&mut [0; HOP_FRAME_BYTES]).await
    };
    let _ = timeout(within, refusal).await;
}

#[cfg(test)]
mod tests;
