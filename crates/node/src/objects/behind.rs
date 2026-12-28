// SPDX-License-Identifier: AGPL-3.0-only
//! The way of a pull to a node that has no connection to this one (ADR 0040 section 2.1), in
//! this order: the dials to its direct addresses; one round of hole punching, on the public
//! network; and then paths through other nodes, its forwarders. Each step has a limit.
//!
//! That the first two failed is kept for a while, so the next pulls start with a forwarder. A
//! direct connection clears it. The forwarders come in a random order, each is dialed at most
//! once in vain for a pull, and one that failed is not asked again before the pull ends.

use std::{
    collections::HashMap,
    ops::Deref,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use pigeon_net::{
    blocks::BlockSource,
    bulk::{BulkStream, OpenFailure},
    dial_filter::DialPolicy,
    forwarding::{ForwardedSource, ForwarderHops, OwnPaths, Unreachable, forwarders_named},
};
use pigeon_proto::challenge::CHALLENGE_NONCE_BYTES;
use tokio::{
    sync::OnceCell,
    time::{Instant, timeout},
};

use super::{
    links::{DialedWay, LoopSender},
    sources::{DirectSource, WayStream},
};
use crate::{
    forwarding::{Ends, FirstHops, OwnEnd},
    nonce_source::NonceSource,
    peer_cache::pinned_peer,
};

fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What an instance needs to go through other nodes, beside its connections.
#[derive(Clone)]
pub(crate) struct ThroughOthers(Arc<Instance>);

struct Instance {
    own: PeerId,
    end: OwnEnd,
    first_hops: FirstHops,
    /// Which relays the node dials; `None` on a private network. That one has no relay and no
    /// hole punching, and its forwarders are the members with a connection.
    relays: Option<DialPolicy>,
    open: OwnPaths,
    unreachable: Mutex<Unreachable>,
}

impl ThroughOthers {
    /// For the node `own` as `end` of its paths. `relays` is `None` on a private network.
    pub(crate) fn new(
        own: PeerId,
        end: OwnEnd,
        first_hops: FirstHops,
        relays: Option<DialPolicy>,
    ) -> Self {
        let unreachable = Unreachable::new(end.limits.unreachable_for());
        Self(Arc::new(Instance {
            own,
            end,
            first_hops,
            relays,
            open: OwnPaths::default(),
            unreachable: Mutex::new(unreachable),
        }))
    }

    /// There is a direct connection to `peer`.
    pub(super) fn reached(&self, peer: &PeerId) {
        lock(&self.0.unreachable).connected(peer);
    }

    /// Whether a pull from `peer` starts with a forwarder.
    pub(super) fn is_unreachable(&self, peer: &PeerId) -> bool {
        lock(&self.0.unreachable).holds(peer, Instant::now())
    }

    /// The relays to dial among the addresses `circuits` of `target`, in their order.
    pub(super) fn relays(&self, circuits: &[Multiaddr], target: &PeerId) -> Vec<Multiaddr> {
        let Instance {
            own, end, relays, ..
        } = &*self.0;
        relays.map_or_else(Vec::new, |policy| {
            forwarders_named(circuits, target, own, policy, &end.limits)
        })
    }
}

/// The forwarders of one pull, for each node behind them.
pub(super) struct PullPaths {
    nonces: Arc<dyn NonceSource>,
    behind: Mutex<HashMap<PeerId, Arc<Forwarders>>>,
}

impl PullPaths {
    /// A pull that asked nobody yet and draws its order from `nonces`.
    pub(super) fn new(nonces: Arc<dyn NonceSource>) -> Self {
        Self {
            nonces,
            behind: Mutex::default(),
        }
    }
}

/// `items` in a random order: that of one fresh nonce for each. `None` when `nonces` fails.
fn shuffled<T>(items: Vec<T>, nonces: &dyn NonceSource) -> Option<Vec<T>> {
    let mut drawn = Vec::with_capacity(items.len());
    for item in items {
        let mut nonce = [0; CHALLENGE_NONCE_BYTES];
        nonces.fill(&mut nonce).ok()?;
        drawn.push((nonce, item));
    }
    drawn.sort_unstable_by_key(|(nonce, _)| *nonce);
    Some(drawn.into_iter().map(|(_, item)| item).collect())
}

/// The forwarders of one node for one pull, with those that failed.
struct Forwarders {
    hops: Hops,
    source: ForwardedSource<Hops, Ends>,
}

/// The connections to the forwarders of one node.
#[derive(Clone)]
struct Hops(Arc<HopsOfAPull>);

struct HopsOfAPull {
    link: LoopSender,
    first_hops: FirstHops,
    /// The address of each forwarder that is dialed when it has no connection.
    dials: HashMap<PeerId, Multiaddr>,
    /// The forwarders in their order.
    order: Vec<PeerId>,
    /// The forwarders that no connection leads to. They are not dialed again.
    out_of_reach: Mutex<Vec<PeerId>>,
}

impl Deref for Hops {
    type Target = HopsOfAPull;

    fn deref(&self) -> &HopsOfAPull {
        &self.0
    }
}

impl Hops {
    /// A direct connection to `forwarder`, dialed when there is none.
    async fn connect(&self, forwarder: PeerId) -> Option<DirectSource> {
        if lock(&self.out_of_reach).contains(&forwarder) {
            return None;
        }
        let address = self.dials.get(&forwarder).cloned();
        let connected = self.link.connect(forwarder, address).await;
        if connected.is_none() {
            lock(&self.out_of_reach).push(forwarder);
        }
        connected
    }

    /// One round of hole punching with `target`, over a circuit through the first of its relays
    /// that can be reached. A direct connection to it when that led to one.
    async fn meet(&self, target: PeerId) -> Option<DirectSource> {
        for relay in &self.order {
            let Some(dial) = self.dials.get(relay) else {
                continue;
            };
            if self.connect(*relay).await.is_some() {
                let circuit = dial.clone().with(Protocol::P2pCircuit);
                let circuit = circuit.with(Protocol::P2p(target));
                return self.link.meet(target, circuit).await;
            }
        }
        None
    }
}

impl ForwarderHops for Hops {
    type Stream = BulkStream;

    async fn open(&self, forwarder: PeerId) -> Result<BulkStream, OpenFailure> {
        let connected = self.connect(forwarder).await.ok_or(OpenFailure::Failed)?;
        self.first_hops.open(connected.connection()).await
    }
}

/// How a pull goes on when the direct dials to a node failed.
pub(super) struct Fallback {
    pub(super) through: ThroughOthers,
    pub(super) pull: Arc<PullPaths>,
    pub(super) link: LoopSender,
    /// The addresses of the node behind a relay.
    pub(super) circuits: Vec<Multiaddr>,
    /// It is known that no direct way leads to the node.
    pub(super) is_known: bool,
}

impl Fallback {
    /// The round of hole punching, unless its result is known, and then the forwarders.
    async fn reach(&self, target: PeerId) -> Reached {
        let Some(forwarders) = self.forwarders(target).await else {
            return Reached::Nobody;
        };
        if !self.is_known {
            let within = self.through.0.end.limits.two_handshakes();
            let round = timeout(within, forwarders.hops.meet(target)).await;
            if let Ok(Some(direct)) = round {
                return Reached::Direct(direct);
            }
            lock(&self.through.0.unreachable).failed(target, Instant::now());
        }
        Reached::Behind(forwarders)
    }

    /// The forwarders of `target` for this pull: the ones that it had before, or new ones.
    async fn forwarders(&self, target: PeerId) -> Option<Arc<Forwarders>> {
        let known = lock(&self.pull.behind).get(&target).cloned();
        if known.is_some() {
            return known;
        }
        let nonces = &*self.pull.nonces;
        let (order, dials) = if self.through.0.relays.is_some() {
            let circuits = shuffled(self.circuits.clone(), nonces)?;
            let dials = self.through.relays(&circuits, &target);
            let dials = dials.into_iter();
            let dials: Vec<_> = dials
                .filter_map(|dial| Some((pinned_peer(&dial)?, dial)))
                .collect();
            let order = dials.iter().map(|(relay, _)| *relay).collect();
            (order, dials.into_iter().collect())
        } else {
            let mut members = self.link.members().await;
            members.retain(|member| *member != target);
            (shuffled(members, nonces)?, HashMap::new())
        };
        if order.is_empty() {
            return None;
        }
        let made = Arc::new(self.made(target, order, dials));
        Some(Arc::clone(
            lock(&self.pull.behind).entry(target).or_insert(made),
        ))
    }

    fn made(
        &self,
        target: PeerId,
        order: Vec<PeerId>,
        dials: HashMap<PeerId, Multiaddr>,
    ) -> Forwarders {
        let Instance {
            end,
            first_hops,
            open,
            ..
        } = &*self.through.0;
        let hops = Hops(Arc::new(HopsOfAPull {
            link: self.link.clone(),
            first_hops: first_hops.clone(),
            dials,
            order: order.clone(),
            out_of_reach: Mutex::default(),
        }));
        let source = ForwardedSource::new(
            target,
            order,
            hops.clone(),
            end.inner.clone(),
            end.judge,
            open.clone(),
            &end.limits,
        );
        Forwarders { hops, source }
    }
}

/// What was found on the way to a node.
enum Reached {
    /// A direct connection.
    Direct(DirectSource),
    /// Its forwarders.
    Behind(Arc<Forwarders>),
    /// Nothing leads to it.
    Nobody,
}

/// A node that had no connection when a pull asked for the way to it.
pub(super) struct FarNode {
    peer: PeerId,
    streams: usize,
    /// The dial to its direct addresses, if there is one.
    dial: Option<DialedWay>,
    /// `None` when only a direct connection leads to it.
    fallback: Option<Fallback>,
    /// What the first stream found; all the others take the same.
    reached: OnceCell<Reached>,
}

impl FarNode {
    /// The node `peer`, which carries `streams` streams at once.
    pub(super) const fn new(
        peer: PeerId,
        streams: usize,
        dial: Option<DialedWay>,
        fallback: Option<Fallback>,
    ) -> Self {
        Self {
            peer,
            streams,
            dial,
            fallback,
            reached: OnceCell::const_new(),
        }
    }

    async fn reach(&self) -> Reached {
        if let Some(direct) = self.dialed().await {
            return Reached::Direct(direct);
        }
        match &self.fallback {
            Some(fallback) => fallback.reach(self.peer).await,
            None => Reached::Nobody,
        }
    }

    /// The connection that the dial gives. With another way left it has one handshake timeout.
    async fn dialed(&self) -> Option<DirectSource> {
        let dial = self.dial.clone()?;
        match &self.fallback {
            Some(fallback) => {
                let within = fallback.through.0.end.limits.handshake();
                timeout(within, dial).await.ok()?.ok()
            }
            None => dial.await.ok(),
        }
    }
}

impl BlockSource for FarNode {
    type Stream = WayStream;

    fn peer(&self) -> PeerId {
        self.peer
    }

    fn streams(&self) -> usize {
        self.streams
    }

    /// Without any way it is [`OpenFailure::Relayed`]: nothing was sent to the node, and a
    /// download leaves it out.
    async fn open(&self) -> Result<WayStream, OpenFailure> {
        match self.reached.get_or_init(|| self.reach()).await {
            Reached::Direct(direct) => direct.open().await.map(WayStream::Left),
            Reached::Behind(forwarders) => forwarders.source.open().await.map(WayStream::Right),
            Reached::Nobody => Err(OpenFailure::Relayed),
        }
    }
}

#[cfg(test)]
mod tests;
