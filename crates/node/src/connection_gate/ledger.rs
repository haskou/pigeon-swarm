// SPDX-License-Identifier: AGPL-3.0-only
//! The counting behind the connection gate: which connections are open or
//! being set up, and whether one more may come in. No network types beyond
//! identifiers, so every rule is a unit test.

use std::collections::{HashMap, HashSet};

use libp2p::{Multiaddr, PeerId, swarm::ConnectionId};

use super::source_prefix::{PrefixLengths, SourcePrefix};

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
    /// How the source prefix of an address is cut.
    pub prefixes: PrefixLengths,
}

/// Why one more connection was refused. The refusal names a rule, never an
/// address or a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// Too many incoming connections are still in their handshake.
    #[error("too many incoming connections are in their handshake")]
    PendingIncoming,
    /// Too many incoming connections are established.
    #[error("too many incoming connections are established")]
    EstablishedIncoming,
    /// The peer already holds as many connections as allowed.
    #[error("the peer already holds the most connections allowed")]
    PerPeer,
    /// The source prefix already holds as many connections as allowed.
    #[error("the source prefix already holds the most connections allowed")]
    PerPrefix,
    /// The remote address has no IP to group by (fail closed).
    #[error("the remote address has no IP address to count against")]
    NoSourceAddress,
    /// An incoming connection finished its handshake without having been
    /// counted as pending (fail closed).
    #[error("the connection was never admitted as pending")]
    NotPending,
}

/// The connections the gate knows of. Every connection id is in at most one
/// of `pending` and `inbound`; `peer_of` holds every established connection;
/// `per_prefix` counts `pending` plus `inbound`.
pub struct ConnectionLedger {
    limits: GateLimits,
    pending: HashMap<ConnectionId, SourcePrefix>,
    inbound: HashMap<ConnectionId, SourcePrefix>,
    peer_of: HashMap<ConnectionId, PeerId>,
    per_peer: HashMap<PeerId, HashSet<ConnectionId>>,
    per_prefix: HashMap<SourcePrefix, usize>,
}

impl ConnectionLedger {
    /// An empty ledger under `limits`.
    #[must_use]
    pub fn new(limits: GateLimits) -> Self {
        Self {
            limits,
            pending: HashMap::new(),
            inbound: HashMap::new(),
            peer_of: HashMap::new(),
            per_peer: HashMap::new(),
            per_prefix: HashMap::new(),
        }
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
        let prefix = self
            .limits
            .prefixes
            .of_multiaddr(remote)
            .ok_or(Refusal::NoSourceAddress)?;
        if !below(self.pending.len(), self.limits.max_pending_incoming) {
            return Err(Refusal::PendingIncoming);
        }
        let from_prefix = self.per_prefix.get(&prefix).copied().unwrap_or(0);
        if !below(from_prefix, self.limits.max_incoming_per_prefix) {
            return Err(Refusal::PerPrefix);
        }
        self.pending.insert(connection, prefix);
        *self.per_prefix.entry(prefix).or_insert(0) += 1;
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
        let Some(prefix) = self.pending.remove(&connection) else {
            return Err(Refusal::NotPending);
        };
        if let Err(refusal) = self.check_established_inbound(&peer) {
            self.release_prefix(prefix);
            return Err(refusal);
        }
        self.inbound.insert(connection, prefix);
        self.record_peer(connection, peer);
        Ok(())
    }

    fn check_established_inbound(&self, peer: &PeerId) -> Result<(), Refusal> {
        if !below(self.inbound.len(), self.limits.max_established_incoming) {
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
        if let Some(prefix) = self.pending.remove(&connection) {
            self.release_prefix(prefix);
        }
        if let Some(prefix) = self.inbound.remove(&connection) {
            self.release_prefix(prefix);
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

    fn release_prefix(&mut self, prefix: SourcePrefix) {
        if let Some(count) = self.per_prefix.get_mut(&prefix) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_prefix.remove(&prefix);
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
        self.pending.is_empty()
            && self.inbound.is_empty()
            && self.peer_of.is_empty()
            && self.per_peer.is_empty()
            && self.per_prefix.is_empty()
    }
}

/// `held` is below `limit`, so one more fits. A limit of zero admits nothing.
fn below(held: usize, limit: u32) -> bool {
    u32::try_from(held).is_ok_and(|held| held < limit)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: GateLimits = GateLimits {
        max_pending_incoming: 3,
        max_established_incoming: 2,
        max_established_per_peer: 2,
        max_incoming_per_prefix: 2,
        prefixes: match PrefixLengths::new(24, 56) {
            Ok(prefixes) => prefixes,
            Err(_) => panic!("valid prefix lengths"),
        },
    };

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
        let mut ledger = ConnectionLedger::new(LIMITS);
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
        let mut ledger = ConnectionLedger::new(LIMITS);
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
        let mut ledger = ConnectionLedger::new(LIMITS);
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
        let mut ledger = ConnectionLedger::new(LIMITS);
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
        let mut ledger = ConnectionLedger::new(LIMITS);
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
        let mut ledger = ConnectionLedger::new(LIMITS);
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
        let mut ledger = ConnectionLedger::new(LIMITS);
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
    fn an_incoming_connection_that_was_never_pending_is_refused() {
        let mut ledger = ConnectionLedger::new(LIMITS);
        assert_eq!(
            ledger.admit_established_inbound(id(1), PeerId::random()),
            Err(Refusal::NotPending)
        );
        assert!(ledger.is_empty());
    }

    #[test]
    fn an_address_without_an_ip_is_refused() {
        let mut ledger = ConnectionLedger::new(LIMITS);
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
        ] {
            let mut ledger = ConnectionLedger::new(limits);
            assert!(ledger.admit_pending(id(1), &here()).is_err());
            assert!(ledger.is_empty());
        }
        let mut ledger = ConnectionLedger::new(GateLimits {
            max_established_per_peer: 0,
            ..LIMITS
        });
        assert_eq!(
            ledger.admit_established_outbound(id(1), PeerId::random()),
            Err(Refusal::PerPeer)
        );
    }
}
