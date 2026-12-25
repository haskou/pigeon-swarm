// SPDX-License-Identifier: AGPL-3.0-only
//! The counting behind the connection gate: which connections are open or
//! being set up, and whether one more may come in. No network types beyond
//! identifiers, so every rule is a unit test.

use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};

use libp2p::{Multiaddr, PeerId, swarm::ConnectionId};

use self::prefix_counts::PrefixCounts;
use super::source_prefix::{PrefixLengths, SourceKeys};

mod prefix_counts;

/// The connection limits of a node. They come from the validated node
/// configuration; no value is fixed in code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateLimits {
    /// Most incoming connections that have not finished their handshake, over
    /// all sources.
    pub max_pending_incoming: u32,
    /// Most established incoming connections, over all sources.
    pub max_established_incoming: u32,
    /// Most established connections to one peer, in both directions.
    pub max_established_per_peer: u32,
    /// Most incoming connections (pending and established) from one source
    /// prefix.
    pub max_incoming_per_prefix: u32,
    /// Most incoming connections still in their handshake from one source
    /// prefix: a share of the handshake pool smaller than the combined share
    /// above, so that no handful of prefixes can hold the whole pool.
    pub max_pending_per_prefix: u32,
    /// Most incoming connections still in their handshake from one IPv6 `/48`.
    pub max_pending_per_ipv6_48: u32,
    /// Most incoming connections (pending and established) from one IPv6 `/48`.
    pub max_incoming_per_ipv6_48: u32,
    /// Most incoming connections still in their handshake from one IPv6 `/32`.
    pub max_pending_per_ipv6_32: u32,
    /// Most incoming connections (pending and established) from one IPv6 `/32`.
    pub max_incoming_per_ipv6_32: u32,
    /// Established slots held back for the operator's `--peer` list: the setting
    /// of `--peer-reserved-slots`. The reserve that acts is
    /// `min(setting, number of configured peers)`, so a node with no `--peer`
    /// reserves nothing.
    pub peer_reserved_slots: u32,
    /// How long a connection may stay in its handshake, on every transport the
    /// node listens on. The gate does not time anything; the swarm builder
    /// applies this value to the TCP and the QUIC transport.
    pub handshake_timeout: Duration,
    /// How the source prefix of an address is cut.
    pub prefixes: PrefixLengths,
}

impl GateLimits {
    /// These limits for an instance that holds at most `incoming` established
    /// incoming connections: no share of a source or a peer is above that total,
    /// the share of an IPv6 `/32` falls with it, so one `/32` holds no larger part
    /// of a smaller total, and the reserve stays below the share of a prefix.
    #[must_use]
    pub fn within(self, incoming: u32) -> Self {
        let per_prefix = self.max_incoming_per_prefix.min(incoming);
        let per_ipv6_48 = self.max_incoming_per_ipv6_48.min(incoming);
        let per_ipv6_32 = self
            .part_of(incoming, self.max_incoming_per_ipv6_32)
            .max(per_ipv6_48);
        Self {
            max_established_incoming: incoming,
            max_established_per_peer: self.max_established_per_peer.min(incoming),
            max_incoming_per_prefix: per_prefix,
            max_pending_per_prefix: self.max_pending_per_prefix.min(incoming),
            max_pending_per_ipv6_48: self.max_pending_per_ipv6_48.min(incoming),
            max_incoming_per_ipv6_48: per_ipv6_48,
            max_pending_per_ipv6_32: self.max_pending_per_ipv6_32.min(per_ipv6_32),
            max_incoming_per_ipv6_32: per_ipv6_32,
            peer_reserved_slots: self.peer_reserved_slots.min(per_prefix.saturating_sub(1)),
            ..self
        }
    }

    /// The part of `share` that `incoming` is of the total, rounded down.
    fn part_of(self, incoming: u32, share: u32) -> u32 {
        let part = u64::from(share) * u64::from(incoming)
            / u64::from(self.max_established_incoming.max(1));
        u32::try_from(part).unwrap_or(u32::MAX).min(incoming)
    }
}

/// Why one more connection was refused. The refusal names a rule, never an
/// address or a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// Too many incoming connections are still in their handshake.
    #[error("too many incoming connections are in their handshake")]
    PendingIncoming,
    /// Too many incoming connections are established. Strangers are counted
    /// against the total less the reserve of the configured peers; a configured
    /// peer against the total.
    #[error("too many incoming connections are established")]
    EstablishedIncoming,
    /// The peer already holds as many connections as allowed.
    #[error("the peer already holds the most connections allowed")]
    PerPeer,
    /// The source prefix already holds as many connections as allowed.
    #[error("the source prefix already holds the most connections allowed")]
    PerPrefix,
    /// The source prefix already holds as many connections in their handshake
    /// as allowed.
    #[error("the source prefix already holds the most handshakes allowed")]
    PendingPerPrefix,
    /// The IPv6 `/48` already holds as many connections as allowed.
    #[error("the IPv6 /48 already holds the most connections allowed")]
    PerSite,
    /// The IPv6 `/48` already holds as many connections in their handshake as allowed.
    #[error("the IPv6 /48 already holds the most handshakes allowed")]
    PendingPerSite,
    /// The IPv6 `/32` already holds as many connections as allowed.
    #[error("the IPv6 /32 already holds the most connections allowed")]
    PerAllocation,
    /// The IPv6 `/32` already holds as many connections in their handshake as allowed.
    #[error("the IPv6 /32 already holds the most handshakes allowed")]
    PendingPerAllocation,
    /// The remote address has no IP to group by (fail closed).
    #[error("the remote address has no IP address to count against")]
    NoSourceAddress,
    /// An incoming connection finished its handshake without having been
    /// counted as pending (fail closed).
    #[error("the connection was never admitted as pending")]
    NotPending,
}

/// An established incoming connection: its source keys, and whether its
/// authenticated peer is one of the configured peers.
struct Inbound {
    keys: SourceKeys,
    configured: bool,
}

/// The connections the gate knows of. Every connection id is in at most one
/// of `pending` and `inbound`; `peer_of` holds every established connection;
/// `prefixes` counts, per level, `pending` plus `inbound` and `pending` alone, and
/// `strangers` counts the `inbound` connections whose peer is not configured.
pub struct ConnectionLedger {
    limits: GateLimits,
    configured_peers: HashSet<PeerId>,
    pending: HashMap<ConnectionId, SourceKeys>,
    inbound: HashMap<ConnectionId, Inbound>,
    strangers: usize,
    peer_of: HashMap<ConnectionId, PeerId>,
    per_peer: HashMap<PeerId, HashSet<ConnectionId>>,
    prefixes: PrefixCounts,
}

impl ConnectionLedger {
    /// An empty ledger under `limits`. `configured_peers` are the peer ids of
    /// the operator's `--peer` list: they hold the reserve of established slots
    /// (see [`GateLimits::peer_reserved_slots`]), by the peer id that their
    /// handshake authenticated.
    #[must_use]
    pub fn new(limits: GateLimits, configured_peers: HashSet<PeerId>) -> Self {
        Self {
            prefixes: PrefixCounts::new(&limits),
            limits,
            configured_peers,
            pending: HashMap::new(),
            inbound: HashMap::new(),
            strangers: 0,
            peer_of: HashMap::new(),
            per_peer: HashMap::new(),
        }
    }

    /// The reserve that acts: the setting, or the number of configured peers
    /// when that is fewer.
    fn reserve(&self) -> u32 {
        let peers = u32::try_from(self.configured_peers.len()).unwrap_or(u32::MAX);
        self.limits.peer_reserved_slots.min(peers)
    }

    /// Admits a new incoming connection, still in its handshake, from `remote`.
    ///
    /// # Errors
    /// The [`Refusal`] of the rule that is full; nothing is recorded then.
    pub fn admit_pending(
        &mut self,
        connection: ConnectionId,
        remote: &Multiaddr,
    ) -> Result<(), Refusal> {
        let keys = self
            .limits
            .prefixes
            .keys_of_multiaddr(remote)
            .ok_or(Refusal::NoSourceAddress)?;
        if !below(self.pending.len(), self.limits.max_pending_incoming) {
            return Err(Refusal::PendingIncoming);
        }
        self.prefixes.check(keys)?;
        self.pending.insert(connection, keys);
        self.prefixes.charge(keys);
        Ok(())
    }

    /// Admits an incoming connection that finished its handshake with `peer`.
    /// On a refusal the connection is forgotten, as the swarm closes it.
    ///
    /// # Errors
    /// The [`Refusal`] of the rule that is full, or [`Refusal::NotPending`].
    pub fn admit_established_inbound(
        &mut self,
        connection: ConnectionId,
        peer: PeerId,
    ) -> Result<(), Refusal> {
        let Some(keys) = self.pending.remove(&connection) else {
            return Err(Refusal::NotPending);
        };
        self.prefixes.release_pending(keys);
        if let Err(refusal) = self.check_established_inbound(&peer) {
            self.prefixes.release_combined(keys);
            return Err(refusal);
        }
        let configured = self.configured_peers.contains(&peer);
        if !configured {
            self.strangers += 1;
        }
        self.inbound
            .insert(connection, Inbound { keys, configured });
        self.record_peer(connection, peer);
        Ok(())
    }

    /// The one rule of the established slots. A configured peer is admitted
    /// while all established incoming connections are below the total; any
    /// other peer only while the connections of other peers are below the total
    /// less the reserve, so the reserve stays free for the configured peers.
    fn check_established_inbound(&self, peer: &PeerId) -> Result<(), Refusal> {
        let (held, limit) = if self.configured_peers.contains(peer) {
            (self.inbound.len(), self.limits.max_established_incoming)
        } else {
            (
                self.strangers,
                self.limits
                    .max_established_incoming
                    .saturating_sub(self.reserve()),
            )
        };
        if !below(held, limit) {
            return Err(Refusal::EstablishedIncoming);
        }
        self.check_per_peer(peer)
    }

    /// Admits an outgoing connection that finished its handshake with `peer`.
    /// Only the per-peer rule applies: outgoing dials are the operator's
    /// `--peer` list, not a way in for strangers.
    ///
    /// # Errors
    /// [`Refusal::PerPeer`] when `peer` already holds the most allowed.
    pub fn admit_established_outbound(
        &mut self,
        connection: ConnectionId,
        peer: PeerId,
    ) -> Result<(), Refusal> {
        self.check_per_peer(&peer)?;
        self.record_peer(connection, peer);
        Ok(())
    }

    fn check_per_peer(&self, peer: &PeerId) -> Result<(), Refusal> {
        let held = self.per_peer.get(peer).map_or(0, HashSet::len);
        if !below(held, self.limits.max_established_per_peer) {
            return Err(Refusal::PerPeer);
        }
        Ok(())
    }

    fn record_peer(&mut self, connection: ConnectionId, peer: PeerId) {
        self.peer_of.insert(connection, peer);
        self.per_peer.entry(peer).or_default().insert(connection);
    }

    /// Forgets `connection` wherever it is: it closed, failed its handshake or
    /// was refused by another rule. Safe to call more than once.
    pub fn forget(&mut self, connection: ConnectionId) {
        if let Some(keys) = self.pending.remove(&connection) {
            self.prefixes.release_pending(keys);
            self.prefixes.release_combined(keys);
        }
        if let Some(inbound) = self.inbound.remove(&connection) {
            if !inbound.configured {
                self.strangers = self.strangers.saturating_sub(1);
            }
            self.prefixes.release_combined(inbound.keys);
        }
        if let Some(peer) = self.peer_of.remove(&connection)
            && let Some(own) = self.per_peer.get_mut(&peer)
        {
            own.remove(&connection);
            if own.is_empty() {
                self.per_peer.remove(&peer);
            }
        }
    }

    /// Incoming connections still in their handshake.
    #[must_use]
    pub fn pending_incoming(&self) -> usize {
        self.pending.len()
    }

    /// Established incoming connections.
    #[must_use]
    pub fn established_incoming(&self) -> usize {
        self.inbound.len()
    }

    /// Whether every map is empty (used by tests to prove nothing leaks).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        let held = [
            self.pending.len(),
            self.inbound.len(),
            self.peer_of.len(),
            self.per_peer.len(),
            self.strangers,
        ];
        held.iter().all(|count| *count == 0) && self.prefixes.is_empty()
    }
}

/// `held` is below `limit`, so one more fits. A limit of zero admits nothing.
fn below(held: usize, limit: u32) -> bool {
    u32::try_from(held).is_ok_and(|held| held < limit)
}

#[cfg(test)]
mod ipv6_tests;
#[cfg(test)]
mod reserve_tests;

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: GateLimits = GateLimits {
        max_pending_incoming: 3,
        max_established_incoming: 2,
        max_established_per_peer: 2,
        max_incoming_per_prefix: 2,
        // Above the combined share, so the combined share is the rule that binds.
        max_pending_per_prefix: 3,
        // Above every other share, so only the tests of the IPv6 levels bind them.
        max_pending_per_ipv6_48: 100,
        max_incoming_per_ipv6_48: 100,
        max_pending_per_ipv6_32: 100,
        max_incoming_per_ipv6_32: 100,
        peer_reserved_slots: 0,
        handshake_timeout: Duration::from_secs(5),
        prefixes: match PrefixLengths::new(24, 56) {
            Ok(prefixes) => prefixes,
            Err(_) => panic!("valid prefix lengths"),
        },
    };

    #[test]
    fn limits_within_a_smaller_total_have_no_share_above_it() {
        let node = GateLimits {
            max_pending_incoming: 128,
            max_established_incoming: 118,
            max_established_per_peer: 8,
            max_incoming_per_prefix: 16,
            max_pending_per_prefix: 9,
            max_pending_per_ipv6_48: 10,
            max_incoming_per_ipv6_48: 17,
            max_pending_per_ipv6_32: 32,
            max_incoming_per_ipv6_32: 64,
            peer_reserved_slots: 15,
            ..LIMITS
        };
        assert_eq!(node.within(118), node);
        let small = GateLimits {
            max_established_incoming: 6,
            max_established_per_peer: 6,
            max_incoming_per_prefix: 6,
            max_pending_per_prefix: 6,
            max_pending_per_ipv6_48: 6,
            max_incoming_per_ipv6_48: 6,
            max_pending_per_ipv6_32: 6,
            max_incoming_per_ipv6_32: 6,
            // Below the share of a prefix; the handshake pool stays as it is.
            peer_reserved_slots: 5,
            ..node
        };
        assert_eq!(node.within(6), small);
        assert_eq!(node.within(0).peer_reserved_slots, 0);
        // The combined and the handshake share of an IPv6 `/32`: 64 of 118 is 55
        // of 102, 37 of 70 and 27 of 50, and never below the 17 of a `/48`.
        let of_ipv6_32 = |incoming| {
            let limits = node.within(incoming);
            (
                limits.max_incoming_per_ipv6_32,
                limits.max_pending_per_ipv6_32,
            )
        };
        assert_eq!(of_ipv6_32(102), (55, 32));
        assert_eq!(of_ipv6_32(70), (37, 32));
        assert_eq!(of_ipv6_32(50), (27, 27));
        assert_eq!(of_ipv6_32(20), (17, 17));
        let largest = GateLimits {
            max_established_incoming: u32::MAX,
            max_incoming_per_ipv6_32: u32::MAX,
            ..node
        };
        assert_eq!(largest.within(u32::MAX), largest);
    }

    fn id(n: usize) -> ConnectionId {
        ConnectionId::new_unchecked(n)
    }

    fn from(text: &str) -> Multiaddr {
        text.parse().unwrap()
    }

    fn here() -> Multiaddr {
        from("/ip4/203.0.113.7/tcp/40000")
    }

    fn elsewhere(n: u8) -> Multiaddr {
        from(&format!("/ip4/198.51.{n}.7/tcp/40000"))
    }

    #[test]
    fn pending_incoming_connections_are_limited_over_all_sources() {
        let mut ledger = ConnectionLedger::new(LIMITS, HashSet::new());
        for n in 0..3_u8 {
            ledger
                .admit_pending(id(usize::from(n)), &elsewhere(n))
                .unwrap();
        }
        assert_eq!(
            ledger.admit_pending(id(9), &elsewhere(9)),
            Err(Refusal::PendingIncoming)
        );
        assert_eq!(ledger.pending_incoming(), 3);
    }

    #[test]
    fn one_source_prefix_cannot_hold_more_than_its_share_of_connections() {
        let mut ledger = ConnectionLedger::new(LIMITS, HashSet::new());
        ledger.admit_pending(id(1), &here()).unwrap();
        ledger
            .admit_pending(id(2), &from("/ip4/203.0.113.200/tcp/1"))
            .unwrap();
        assert_eq!(
            ledger.admit_pending(id(3), &from("/ip4/203.0.113.9/tcp/2")),
            Err(Refusal::PerPrefix)
        );
        // A neighbouring prefix is unaffected.
        ledger.admit_pending(id(4), &elsewhere(1)).unwrap();
    }

    #[test]
    fn the_prefix_share_counts_established_connections_too() {
        let mut ledger = ConnectionLedger::new(LIMITS, HashSet::new());
        ledger.admit_pending(id(1), &here()).unwrap();
        ledger
            .admit_established_inbound(id(1), PeerId::random())
            .unwrap();
        ledger.admit_pending(id(2), &here()).unwrap();
        assert_eq!(
            ledger.admit_pending(id(3), &here()),
            Err(Refusal::PerPrefix)
        );
    }

    #[test]
    fn established_incoming_connections_are_limited_over_all_sources() {
        let mut ledger = ConnectionLedger::new(LIMITS, HashSet::new());
        for n in 0..3_u8 {
            ledger
                .admit_pending(id(usize::from(n)), &elsewhere(n))
                .unwrap();
        }
        ledger
            .admit_established_inbound(id(0), PeerId::random())
            .unwrap();
        ledger
            .admit_established_inbound(id(1), PeerId::random())
            .unwrap();
        assert_eq!(
            ledger.admit_established_inbound(id(2), PeerId::random()),
            Err(Refusal::EstablishedIncoming)
        );
        assert_eq!(ledger.established_incoming(), 2);
    }

    #[test]
    fn a_peer_cannot_hold_more_connections_than_allowed_in_either_direction() {
        let mut ledger = ConnectionLedger::new(LIMITS, HashSet::new());
        let peer = PeerId::random();
        ledger.admit_pending(id(1), &elsewhere(1)).unwrap();
        ledger.admit_established_inbound(id(1), peer).unwrap();
        ledger.admit_established_outbound(id(2), peer).unwrap();
        assert_eq!(
            ledger.admit_established_outbound(id(3), peer),
            Err(Refusal::PerPeer)
        );
        ledger.admit_pending(id(4), &elsewhere(2)).unwrap();
        assert_eq!(
            ledger.admit_established_inbound(id(4), peer),
            Err(Refusal::PerPeer)
        );
    }

    #[test]
    fn a_refused_established_connection_gives_its_prefix_share_back() {
        let mut ledger = ConnectionLedger::new(LIMITS, HashSet::new());
        let peer = PeerId::random();
        ledger.admit_established_outbound(id(1), peer).unwrap();
        ledger.admit_established_outbound(id(2), peer).unwrap();
        ledger.admit_pending(id(3), &here()).unwrap();
        assert_eq!(
            ledger.admit_established_inbound(id(3), peer),
            Err(Refusal::PerPeer)
        );
        // Both prefix slots are free again.
        ledger.admit_pending(id(4), &here()).unwrap();
        ledger.admit_pending(id(5), &here()).unwrap();
    }

    #[test]
    fn closing_a_connection_frees_every_slot_it_held_and_forgetting_twice_is_harmless() {
        let mut ledger = ConnectionLedger::new(LIMITS, HashSet::new());
        let peer = PeerId::random();
        ledger.admit_pending(id(1), &here()).unwrap();
        ledger.admit_established_inbound(id(1), peer).unwrap();
        ledger.admit_pending(id(2), &here()).unwrap();
        ledger.forget(id(1));
        ledger.forget(id(1));
        ledger.forget(id(2));
        assert!(ledger.is_empty());
    }

    #[test]
    fn a_ledger_that_holds_any_connection_is_not_empty() {
        let mut ledger = ConnectionLedger::new(LIMITS, HashSet::new());
        assert!(ledger.is_empty());
        // An outgoing connection is in the peer maps only.
        ledger
            .admit_established_outbound(id(1), PeerId::random())
            .unwrap();
        assert!(!ledger.is_empty());
        ledger.forget(id(1));
        assert!(ledger.is_empty());
        ledger.admit_pending(id(2), &here()).unwrap();
        assert!(!ledger.is_empty());
        ledger
            .admit_established_inbound(id(2), PeerId::random())
            .unwrap();
        assert!(!ledger.is_empty());
    }

    #[test]
    fn an_incoming_connection_that_was_never_pending_is_refused() {
        let mut ledger = ConnectionLedger::new(LIMITS, HashSet::new());
        assert_eq!(
            ledger.admit_established_inbound(id(1), PeerId::random()),
            Err(Refusal::NotPending)
        );
        assert!(ledger.is_empty());
    }

    #[test]
    fn an_address_without_an_ip_is_refused() {
        let mut ledger = ConnectionLedger::new(LIMITS, HashSet::new());
        assert_eq!(
            ledger.admit_pending(id(1), &from("/memory/7")),
            Err(Refusal::NoSourceAddress)
        );
        assert!(ledger.is_empty());
    }

    #[test]
    fn a_limit_of_zero_admits_nothing() {
        for limits in [
            GateLimits {
                max_pending_incoming: 0,
                ..LIMITS
            },
            GateLimits {
                max_incoming_per_prefix: 0,
                ..LIMITS
            },
            GateLimits {
                max_pending_per_prefix: 0,
                ..LIMITS
            },
        ] {
            let mut ledger = ConnectionLedger::new(limits, HashSet::new());
            assert!(ledger.admit_pending(id(1), &here()).is_err());
            assert!(ledger.is_empty());
        }
        let mut ledger = ConnectionLedger::new(
            GateLimits {
                max_established_per_peer: 0,
                ..LIMITS
            },
            HashSet::new(),
        );
        assert_eq!(
            ledger.admit_established_outbound(id(1), PeerId::random()),
            Err(Refusal::PerPeer)
        );
    }
}
