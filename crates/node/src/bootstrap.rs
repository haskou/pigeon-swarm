// SPDX-License-Identifier: AGPL-3.0-only
//! How a node that knows nobody finds the network (networks design section
//! 4.3.1): it dials the peers of its cache, then the addresses of its
//! invitation, and counts a peer as authenticated only on a connection whose
//! handshake, node proof and signed peer record all name that peer.
//!
//! A round starts on a redial tick while no peer is authenticated and dials
//! one source; when a round ends with no authenticated peer the next tick tries
//! the following source, and the one after that starts again from the cache,
//! so the dials never come faster than the redial interval. `--peer` dials are
//! the operator's own and are not part of a round: they never write the cache.
//!
//! The cache is written only from an outbound connection of a round, by
//! [`PeerCache::record_success`] with a [`VerifiedOutbound`], so an inbound
//! connection cannot put a peer into it. The file is rewritten at most once
//! every [`SAVE_INTERVAL_MS`] and when the node stops.

mod connections;
mod record;
mod round;
#[cfg(test)]
pub(crate) mod test_support;

use std::{collections::HashMap, path::PathBuf, sync::Arc, time::Duration};

use libp2p::{
    Multiaddr, PeerId,
    core::ConnectedPoint,
    identify,
    swarm::{
        ConnectionId,
        dial_opts::{DialOpts, PeerCondition},
    },
};
use pigeon_crypto::clock::Clock;
use pigeon_net::dial_filter::{DialPolicy, check_dial};
use pigeon_platform::clock::SystemClock;

use crate::{
    millis::{duration_millis, node_time_ms},
    node_proof::ConnectionClass,
    peer_cache::{
        CacheWrite, PeerCache, PeerCacheCap, TestDialOutcome, VerifiedOutbound, pinned_peer,
    },
};
use connections::{Authenticated, Connections};
pub use record::{RecordRefusal, verified_peer_record};
use round::{Round, Source};

/// The most peers one round of the cache dials. The next round after a failed
/// one dials the following peers of the plan, so a long cache of dead peers is
/// walked, never dialled all at once.
pub const CACHE_DIALS_PER_ROUND: usize = 16;

/// The longest the cache file goes unwritten after a change, so a burst of
/// connections writes it once.
pub const SAVE_INTERVAL_MS: u64 = 10_000;

/// One dial the node is asked to make: to one peer, through the addresses that
/// pin it.
pub struct Dial {
    peer: PeerId,
    addresses: Vec<Multiaddr>,
    options: DialOpts,
}

impl Dial {
    /// A dial to `peer` through `addresses`, which fails when another peer
    /// answers, and only through these addresses. It is not started while
    /// `peer` is connected or dialled already.
    pub(crate) fn new(peer: PeerId, addresses: Vec<Multiaddr>) -> Self {
        Self::with_condition(peer, addresses, PeerCondition::DisconnectedAndNotDialing)
    }

    /// A dial like [`Dial::new`] that is started whether or not `peer` is
    /// connected: a test dial must prove that this node reaches the peer, and a
    /// connection the peer opened proves nothing of it.
    fn test(peer: PeerId, addresses: Vec<Multiaddr>) -> Self {
        Self::with_condition(peer, addresses, PeerCondition::NotDialing)
    }

    fn with_condition(peer: PeerId, addresses: Vec<Multiaddr>, condition: PeerCondition) -> Self {
        let options = DialOpts::peer_id(peer)
            .addresses(addresses.clone())
            .condition(condition)
            .build();
        Self {
            peer,
            addresses,
            options,
        }
    }

    /// The peer the dial is pinned to.
    #[must_use]
    pub const fn peer(&self) -> PeerId {
        self.peer
    }

    /// The addresses the dial goes through, each ending in `/p2p/<peer>`.
    #[must_use]
    pub fn addresses(&self) -> &[Multiaddr] {
        &self.addresses
    }

    /// The identifier its connection or its failure carries.
    #[must_use]
    pub fn connection(&self) -> ConnectionId {
        self.options.connection_id()
    }

    /// The options to hand to the swarm.
    #[must_use]
    pub fn into_options(self) -> DialOpts {
        self.options
    }
}

/// The bootstrap state of one node.
pub struct Bootstrap {
    cache: PeerCache,
    cache_file: Option<PathBuf>,
    invitation: Vec<Multiaddr>,
    clock: Arc<dyn Clock>,
    /// How long a dial may take from its start to an authenticated peer: the
    /// handshake and the node proof exchange.
    dial_timeout_ms: u64,
    connections: Connections,
    round: Option<Round>,
    /// The test dials in flight, each to the cache entry it checks.
    test_dials: HashMap<ConnectionId, PeerId>,
    /// Where in the cache plan the next round starts.
    cursor: usize,
    /// Test dials ordered by a cache write, started at the next tick.
    queued: Vec<Dial>,
    reported: u32,
    dirty: bool,
    saved_at_ms: Option<u64>,
}

impl Bootstrap {
    /// A node with no cache, no invitation and no file: it counts its
    /// authenticated peers and dials nobody. `dial_timeout` bounds one dial.
    /// [`Bootstrap::starting_from`] gives it its cache, and with it the one
    /// dial policy.
    #[must_use]
    pub fn idle(dial_timeout: Duration) -> Self {
        Self {
            cache: PeerCache::empty(PeerCacheCap::default(), DialPolicy::default()),
            cache_file: None,
            invitation: Vec::new(),
            clock: Arc::new(SystemClock),
            dial_timeout_ms: duration_millis(dial_timeout),
            connections: Connections::default(),
            round: None,
            test_dials: HashMap::new(),
            cursor: 0,
            queued: Vec::new(),
            reported: 0,
            dirty: false,
            saved_at_ms: None,
        }
    }

    /// This bootstrap starting from `cache`, written to `cache_file`, and from
    /// the `invitation` addresses the dial filter of the policy of `cache`
    /// admits: the cache holds the one dial policy of the bootstrap. The ones it
    /// refuses are counted in one log line and never dialled.
    #[must_use]
    pub fn starting_from(
        mut self,
        cache: PeerCache,
        cache_file: PathBuf,
        invitation: Vec<Multiaddr>,
    ) -> Self {
        let (admitted, refused): (Vec<_>, Vec<_>) = invitation
            .into_iter()
            .partition(|address| check_dial(address, cache.policy()).is_ok());
        if !refused.is_empty() {
            tracing::warn!(
                refused = refused.len(),
                "addresses of the invitation are refused by the dial filter and are not dialled"
            );
        }
        self.cache = cache;
        self.cache_file = Some(cache_file);
        self.invitation = admitted;
        self
    }

    /// This bootstrap reading time from `clock`.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// The addresses of the invitation that will be dialled.
    #[cfg(test)]
    #[must_use]
    pub fn invitation_addresses(&self) -> &[Multiaddr] {
        &self.invitation
    }

    /// The peer cache.
    #[cfg(test)]
    #[must_use]
    pub fn cache(&self) -> &PeerCache {
        &self.cache
    }

    /// The dials of this tick: the test dials that cache writes ordered, and
    /// the dials of the next round when one is due.
    pub fn tick(&mut self) -> Vec<Dial> {
        let now_ms = node_time_ms(self.clock.as_ref());
        self.expire(now_ms);
        self.save_if_due(now_ms);
        let mut dials = std::mem::take(&mut self.queued);
        let mut source = self.next_source();
        while let Some(next) = source {
            let planned = self.plan(next, now_ms);
            if planned.is_empty() {
                source = next.following();
                continue;
            }
            let mut round = Round::new(next, now_ms);
            for (peer, addresses) in planned {
                let dial = Dial::new(peer, addresses);
                round.dialing(dial.connection(), peer);
                dials.push(dial);
            }
            self.round = Some(round);
            break;
        }
        dials
    }

    /// The dial `connection` was refused before it started (a dial of that
    /// peer was already running, or the peer connected meanwhile).
    pub fn dial_not_started(&mut self, connection: ConnectionId) {
        if let Some(round) = &mut self.round {
            round.not_started(connection);
        }
        self.test_dials.remove(&connection);
    }

    /// A connection to `peer` is open at `point`.
    pub fn opened(&mut self, connection: ConnectionId, peer: PeerId, point: &ConnectedPoint) {
        self.connections.opened(connection, peer, point.clone());
    }

    /// A node proof verified on `connection`. The new count of authenticated
    /// peers, when it changed.
    pub fn node_verified(&mut self, connection: ConnectionId) -> Option<u32> {
        let ready = self.connections.node_verified(connection);
        self.authenticated(ready)
    }

    /// Identify delivered `info` on `connection` to `peer`. The new count of
    /// authenticated peers, when it changed.
    pub fn identified(
        &mut self,
        connection: ConnectionId,
        peer: PeerId,
        info: &identify::Info,
    ) -> Option<u32> {
        match verified_peer_record(peer, info) {
            Ok(record) => {
                let ready = self.connections.identified(connection, record);
                self.authenticated(ready)
            }
            Err(refusal) => {
                tracing::debug!(%peer, ?refusal, "the identify message does not vouch for the peer");
                None
            }
        }
    }

    /// The dial `connection` ended without a connection.
    pub fn dial_failed(&mut self, connection: ConnectionId) {
        self.dial_ended(connection);
    }

    /// `connection` closed. The new count of authenticated peers, when it
    /// changed.
    pub fn closed(&mut self, connection: ConnectionId) -> Option<u32> {
        self.connections.closed(connection);
        self.dial_ended(connection);
        self.changed()
    }

    /// Writes the cache file if it changed since the last write; at stop.
    pub fn flush(&mut self) {
        if self.dirty {
            let now_ms = node_time_ms(self.clock.as_ref());
            self.save(now_ms);
        }
    }

    fn authenticated(&mut self, ready: Option<Authenticated>) -> Option<u32> {
        let ready = ready?;
        let now_ms = node_time_ms(self.clock.as_ref());
        self.record_success(&ready, now_ms);
        self.changed()
    }

    /// The count of authenticated peers, when it differs from the last one
    /// reported.
    fn changed(&mut self) -> Option<u32> {
        let count = self.connections.authenticated_peers();
        (std::mem::replace(&mut self.reported, count) != count).then_some(count)
    }

    /// What an authenticated connection does to the cache: a test dial that
    /// answered keeps its entry; a dial of the current round writes the peer;
    /// any other connection, inbound or `--peer`, writes nothing.
    fn record_success(&mut self, ready: &Authenticated, now_ms: u64) {
        if let Some(candidate) = self.test_dials.remove(&ready.connection) {
            if let Some(write) =
                self.cache
                    .resolve_test_dial(candidate, TestDialOutcome::Answered, now_ms)
            {
                self.after_write(write, now_ms);
            }
            return;
        }
        let Some(round) = self
            .round
            .as_mut()
            .filter(|round| round.owns(ready.connection))
        else {
            return;
        };
        round.authenticated(ready.connection);
        let Some(success) = VerifiedOutbound::new(
            &ready.point,
            ready.peer,
            ConnectionClass::Node,
            &ready.record,
            self.cache.policy(),
        ) else {
            return;
        };
        let write = self.cache.record_success(success, now_ms);
        self.after_write(write, now_ms);
    }

    fn dial_ended(&mut self, connection: ConnectionId) {
        if let Some(round) = &mut self.round {
            round.failed(connection);
        }
        if let Some(candidate) = self.test_dials.remove(&connection) {
            let now_ms = node_time_ms(self.clock.as_ref());
            if let Some(write) =
                self.cache
                    .resolve_test_dial(candidate, TestDialOutcome::Failed, now_ms)
            {
                self.after_write(write, now_ms);
            }
        }
    }

    /// Marks the cache changed, and starts the test dial a write asks for.
    fn after_write(&mut self, mut write: CacheWrite, now_ms: u64) {
        self.dirty = true;
        while let CacheWrite::TestDial { candidate } = write {
            let addresses = self.cache.dial_addresses_of(candidate);
            // A candidate this node dialled and authenticated answered already;
            // one connected only by its own dial in proves nothing, and one
            // with no address to dial cannot answer.
            let outcome = if self.connections.holds_dialed(candidate) {
                Some(TestDialOutcome::Answered)
            } else if addresses.is_empty() {
                Some(TestDialOutcome::Failed)
            } else {
                None
            };
            let Some(outcome) = outcome else {
                let dial = Dial::test(candidate, addresses);
                self.test_dials.insert(dial.connection(), candidate);
                self.queued.push(dial);
                break;
            };
            match self.cache.resolve_test_dial(candidate, outcome, now_ms) {
                Some(next) => write = next,
                None => break,
            }
        }
        self.save_if_due(now_ms);
    }

    /// Fails the dials that outlived the timeout, test dials included.
    fn expire(&mut self, now_ms: u64) {
        if let Some(round) = &mut self.round {
            round.expire(now_ms, self.dial_timeout_ms);
        }
        for write in self.cache.expire_test_dials(now_ms, self.dial_timeout_ms) {
            self.after_write(write, now_ms);
        }
    }

    /// The source to start a round from now: none while a round is in flight
    /// or while this node holds an authenticated peer it dialled; otherwise the
    /// cache, or the source that follows the round that just ended without
    /// one. A peer that connected in decides nothing: whoever knows the
    /// address of this node could else keep it from ever dialling its own
    /// peers.
    fn next_source(&mut self) -> Option<Source> {
        match self.round.take() {
            Some(round) if !round.is_settled() => {
                self.round = Some(round);
                None
            }
            Some(round) => self.settled(round),
            None => (!self.connections.holds_any_dialed()).then_some(Source::Cache),
        }
    }

    /// Applies what a finished round found and names the source after it.
    fn settled(&mut self, round: Round) -> Option<Source> {
        let outcome = round.into_outcome();
        if outcome.source == Source::Cache {
            self.cache
                .record_failed_round(&outcome.failed, outcome.authenticated);
            self.dirty |= outcome.authenticated && !outcome.failed.is_empty();
            self.cursor = if outcome.authenticated {
                0
            } else {
                self.cursor.saturating_add(CACHE_DIALS_PER_ROUND)
            };
        }
        if outcome.authenticated {
            None
        } else {
            outcome.source.following()
        }
    }

    /// The peers to dial from `source`, each with its addresses, none that is
    /// connected already.
    fn plan(&self, source: Source, now_ms: u64) -> Vec<(PeerId, Vec<Multiaddr>)> {
        let addresses = match source {
            Source::Cache => self.cache.dial_plan(now_ms),
            Source::Invitation => self.invitation.clone(),
        };
        let mut peers: Vec<_> = by_peer(addresses)
            .into_iter()
            .filter(|(peer, _)| !self.connections.holds(*peer))
            .collect();
        if source == Source::Cache {
            // A cursor past the end starts the walk again.
            let start = if self.cursor < peers.len() {
                self.cursor
            } else {
                0
            };
            peers = peers
                .into_iter()
                .skip(start)
                .take(CACHE_DIALS_PER_ROUND)
                .collect();
        }
        peers
    }

    fn save_if_due(&mut self, now_ms: u64) {
        let due = self
            .saved_at_ms
            .is_none_or(|at| now_ms >= at.saturating_add(SAVE_INTERVAL_MS));
        if self.dirty && due {
            self.save(now_ms);
        }
    }

    fn save(&mut self, now_ms: u64) {
        self.saved_at_ms = Some(now_ms);
        let Some(file) = &self.cache_file else {
            self.dirty = false;
            return;
        };
        match self.cache.save(file) {
            Ok(()) => self.dirty = false,
            Err(error) => {
                tracing::warn!(kind = ?error.kind(), "the peer cache file cannot be written");
            }
        }
    }
}

/// The addresses grouped by the peer each pins, in order of first appearance.
/// An address that pins no peer is dropped: it cannot be dialled pinned.
fn by_peer(addresses: Vec<Multiaddr>) -> Vec<(PeerId, Vec<Multiaddr>)> {
    let mut peers: Vec<(PeerId, Vec<Multiaddr>)> = Vec::new();
    let mut place: HashMap<PeerId, usize> = HashMap::new();
    for address in addresses {
        let Some(peer) = pinned_peer(&address) else {
            continue;
        };
        if let Some(&index) = place.get(&peer) {
            peers[index].1.push(address);
        } else {
            place.insert(peer, peers.len());
            peers.push((peer, vec![address]));
        }
    }
    peers
}

#[cfg(test)]
mod tests;
