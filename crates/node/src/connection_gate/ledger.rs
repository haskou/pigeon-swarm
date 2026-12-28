// SPDX-License-Identifier: AGPL-3.0-only
//! The counting behind the connection gate: which connections are open or
//! being set up, and whether one more may come in. No network types beyond
//! identifiers, so every rule is a unit test.

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    time::Duration,
};

use libp2p::{Multiaddr, PeerId, multiaddr::Protocol, swarm::ConnectionId};

use self::{listed_slots::ListedSlots, prefix_counts::PrefixCounts};
use super::{
    ConnectionPath, GateConfig,
    source_prefix::{PrefixLengths, SourceKeys},
};

mod listed_slots;
mod prefix_counts;

/// The connection limits of a node. They come from the validated node
/// configuration; no value is fixed in code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateLimits {
    /// Most incoming TCP connections that have not finished their handshake,
    /// over all sources. A private network keeps some of them for the addresses of
    /// its listed peers ([`ListedSources`](super::ListedSources)); every other source gets the rest.
    pub max_pending_incoming: u32,
    /// Most incoming QUIC connections that have not finished their handshake,
    /// over all sources: slots of their own, so a flood of QUIC opening packets
    /// takes none of the slots above.
    pub max_pending_quic: u32,
    /// Most established incoming connections, over all sources.
    pub max_established_incoming: u32,
    /// Most established connections to one peer, in both directions.
    pub max_established_per_peer: u32,
    /// Most incoming connections from one source prefix: TCP from its first
    /// packet, QUIC once its handshake is done.
    pub max_incoming_per_prefix: u32,
    /// Most incoming connections still in their handshake from one source
    /// prefix, for TCP and for QUIC each: a share of the slots smaller than the
    /// combined share above, so that no handful of prefixes can hold them all.
    pub max_pending_per_prefix: u32,
    /// Most incoming connections still in their handshake from one IPv6 `/48`, for
    /// TCP and for QUIC each.
    pub max_pending_per_ipv6_48: u32,
    /// Most incoming connections from one IPv6 `/48`, counted as for a source prefix.
    pub max_incoming_per_ipv6_48: u32,
    /// Most incoming connections still in their handshake from one IPv6 `/32`, for
    /// TCP and for QUIC each.
    pub max_pending_per_ipv6_32: u32,
    /// Most incoming connections from one IPv6 `/32`, counted as for a source prefix.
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
    /// Too many incoming connections are still in their handshake: every slot that
    /// is open to this source is taken, those kept for listed addresses left out.
    #[error("too many incoming connections are in their handshake")]
    PendingIncoming,
    /// Too many incoming QUIC connections are still in their handshake.
    #[error("too many incoming QUIC connections are in their handshake")]
    PendingQuic,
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
    /// The connection comes through a relay at which this node holds no reservation, or
    /// its address names no relay (fail closed).
    #[error("this node holds no reservation at the relay")]
    UnknownRelay,
    /// The relay opened more connections to this node than it may in this time.
    #[error("the relay opens connections too fast")]
    RelayRate,
    /// The most connections through one relay are open or being set up.
    #[error("too many connections run through the relay")]
    PerRelay,
    /// The most incoming connections through relays are open or being set up.
    #[error("too many incoming connections run through relays")]
    RelayedIncoming,
    /// The most connections that this node opens through relays are open or being set up.
    #[error("too many outgoing connections run through relays")]
    RelayedOutgoing,
    /// The peer already holds a connection through a relay.
    #[error("the peer already holds a connection through a relay")]
    RelayedPerPeer,
    /// The dial names an address behind a relay beside others, so it could open more than
    /// the one circuit that is counted.
    #[error("a dial through a relay names one address")]
    RelayedBesideOthers,
}

/// How an incoming connection reached the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transport {
    /// TCP: a completed accept shows that the source receives at its address.
    Tcp,
    /// QUIC. The ledger takes its source address as a claim until the handshake ends, and
    /// does not rely on the Retry of the transport. Every other form with an IP address
    /// counts as QUIC, so an unknown one never takes a TCP slot.
    Quic,
}

impl Transport {
    fn of(remote: &Multiaddr) -> Self {
        match remote.iter().nth(1) {
            Some(Protocol::Tcp(_)) => Self::Tcp,
            _ => Self::Quic,
        }
    }
}

/// The slot that a handshake holds.
#[derive(Clone, Copy)]
enum Slot {
    /// A TCP slot that is open to every source, charged to the shares of its prefix.
    Open,
    /// A TCP slot that is kept for this listed address, outside every share.
    Listed(IpAddr),
    /// A QUIC slot, charged to the QUIC shares of the prefix.
    Quic,
}

/// An incoming connection in its handshake.
struct Handshake {
    keys: SourceKeys,
    slot: Slot,
}

/// An established incoming connection, or one that a peer made this node open: its
/// source keys, and whether its authenticated peer is one of the configured peers.
struct Inbound {
    keys: SourceKeys,
    configured: bool,
}

/// The connections the gate knows of. Every connection id is in at most one
/// of `pending` and `inbound`; `peer_of` holds every established connection;
/// `pending_quic` counts the QUIC connections of `pending` and `listed` those in the slot of
/// a listed address; `prefixes` counts the others of `pending`, and `inbound`, per level, and
/// `strangers` the `inbound` connections whose peer is not configured.
pub struct ConnectionLedger {
    limits: GateLimits,
    configured_peers: HashSet<PeerId>,
    pending: HashMap<ConnectionId, Handshake>,
    pending_quic: usize,
    listed: ListedSlots,
    inbound: HashMap<ConnectionId, Inbound>,
    strangers: usize,
    peer_of: HashMap<ConnectionId, PeerId>,
    per_peer: HashMap<PeerId, HashSet<ConnectionId>>,
    prefixes: PrefixCounts,
}

impl ConnectionLedger {
    /// An empty ledger under `gate`: its limits, the peer ids that hold the reserve
    /// of established slots (see [`GateLimits::peer_reserved_slots`]) once their handshake
    /// authenticated them, and the addresses that hold handshake slots.
    #[must_use]
    pub fn from_config(gate: GateConfig) -> Self {
        // Every field by name, so that a new one cannot be left out in silence.
        let GateConfig {
            limits,
            configured_peers,
            listed_sources,
            max_waiting_quic: _,
        } = gate;
        Self {
            prefixes: PrefixCounts::new(&limits),
            limits,
            configured_peers,
            pending: HashMap::new(),
            pending_quic: 0,
            listed: ListedSlots::new(listed_sources),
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

    /// Admits a new incoming connection, still in its handshake, from `remote`. A
    /// listed address takes its own slots first, which leaves the open ones to the
    /// nodes that have none.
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
        let slot = match Transport::of(remote) {
            Transport::Tcp => match self.listed.take(remote) {
                Some(address) => Slot::Listed(address),
                None => self.take_open(keys)?,
            },
            // The source of a QUIC connection is a claim, so it never asks the list.
            Transport::Quic => self.take_quic(keys)?,
        };
        self.pending.insert(connection, Handshake { keys, slot });
        Ok(())
    }

    /// Takes a TCP slot that is open to every source, and a part of the shares of `keys`.
    fn take_open(&mut self, keys: SourceKeys) -> Result<Slot, Refusal> {
        let held = self.pending_incoming().saturating_sub(self.listed.in_use());
        let open = self
            .limits
            .max_pending_incoming
            .saturating_sub(self.listed.reserve());
        if !below(held, open) {
            return Err(Refusal::PendingIncoming);
        }
        self.prefixes.check_handshake(keys, Transport::Tcp)?;
        self.prefixes.charge_handshake(keys, Transport::Tcp);
        Ok(Slot::Open)
    }

    /// Takes a QUIC slot, and a part of the QUIC shares of `keys`.
    fn take_quic(&mut self, keys: SourceKeys) -> Result<Slot, Refusal> {
        if !below(self.pending_quic, self.limits.max_pending_quic) {
            return Err(Refusal::PendingQuic);
        }
        self.prefixes.check_handshake(keys, Transport::Quic)?;
        self.prefixes.charge_handshake(keys, Transport::Quic);
        self.pending_quic += 1;
        Ok(Slot::Quic)
    }

    /// Takes `connection` out of the handshakes and gives back all that it held there.
    /// The handshake that ended, or `None` when it was in none.
    fn end_handshake(&mut self, connection: ConnectionId) -> Option<Handshake> {
        let handshake = self.pending.remove(&connection)?;
        match handshake.slot {
            Slot::Open => self
                .prefixes
                .release_handshake(handshake.keys, Transport::Tcp),
            Slot::Listed(address) => self.listed.give_back(address),
            Slot::Quic => {
                self.pending_quic = self.pending_quic.saturating_sub(1);
                self.prefixes
                    .release_handshake(handshake.keys, Transport::Quic);
            }
        }
        Some(handshake)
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
        let Handshake { keys, slot } = self.end_handshake(connection).ok_or(Refusal::NotPending)?;
        match slot {
            // An open slot was counted in the share from its start, so only a listed
            // address that finished in between can have taken its place.
            Slot::Open | Slot::Quic => self.prefixes.check_combined(keys)?,
            Slot::Listed(_) => self.prefixes.check_finished(keys)?,
        }
        self.establish_incoming(connection, peer, keys)
    }

    /// Admits a connection that `peer` made this node open to `dialed`, once its
    /// handshake is done, by the rules of an incoming one that came from there.
    ///
    /// # Errors
    /// The [`Refusal`] of the rule that is full, or [`Refusal::NoSourceAddress`] when
    /// `dialed` has no IP address of the peer itself.
    pub fn admit_dialed_for_peer(
        &mut self,
        connection: ConnectionId,
        peer: PeerId,
        dialed: &Multiaddr,
    ) -> Result<(), Refusal> {
        Self::check_address_of_peer(dialed)?;
        let keys = self
            .limits
            .prefixes
            .keys_of_multiaddr(dialed)
            .ok_or(Refusal::NoSourceAddress)?;
        self.prefixes.check_combined(keys)?;
        self.establish_incoming(connection, peer, keys)
    }

    /// Whether a dial that a peer asked for, to `addresses`, may start: one more incoming
    /// connection fits, and every address is one of the peer itself. `peer` is `None` when
    /// the dial names nobody.
    ///
    /// # Errors
    /// [`Refusal::EstablishedIncoming`] or [`Refusal::NoSourceAddress`].
    pub fn check_dial_for_peer(
        &self,
        peer: Option<&PeerId>,
        addresses: &[Multiaddr],
    ) -> Result<(), Refusal> {
        self.check_incoming_total(peer)?;
        addresses.iter().try_for_each(Self::check_address_of_peer)
    }

    /// Whether `dialed` leads to the peer itself: the IP address in a circuit address is the
    /// one of the relay, so there is nothing to count such a connection against.
    fn check_address_of_peer(dialed: &Multiaddr) -> Result<(), Refusal> {
        match ConnectionPath::outbound(dialed) {
            ConnectionPath::Direct => Ok(()),
            ConnectionPath::Relayed => Err(Refusal::NoSourceAddress),
        }
    }

    /// Records an incoming connection whose shares of `keys` have room, when the total
    /// and the peer have room too.
    fn establish_incoming(
        &mut self,
        connection: ConnectionId,
        peer: PeerId,
        keys: SourceKeys,
    ) -> Result<(), Refusal> {
        self.check_incoming_total(Some(&peer))?;
        self.check_per_peer(&peer)?;
        self.prefixes.charge_combined(keys);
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
    /// less the reserve, so the reserve stays free for the configured peers. `None`
    /// is a peer that is not known yet, and counts as any other.
    ///
    /// # Errors
    /// [`Refusal::EstablishedIncoming`] when no slot is left for `peer`.
    pub fn check_incoming_total(&self, peer: Option<&PeerId>) -> Result<(), Refusal> {
        let configured = peer.is_some_and(|peer| self.configured_peers.contains(peer));
        let (held, limit) = if configured {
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
        Ok(())
    }

    /// Admits a connection that this node chose to open, once its handshake with
    /// `peer` is done. Only the per-peer rule applies: such a dial is no way in for
    /// strangers ([`ConnectionLedger::admit_dialed_for_peer`] takes the other kind).
    /// A connection through a relay counts here in the same way, in either direction,
    /// because its address is the one of the relay
    /// ([`RelayedLedger`](super::RelayedLedger) has its other rules).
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
        self.end_handshake(connection);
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

    /// Incoming TCP connections still in their handshake, those in the slots of listed
    /// addresses included.
    #[must_use]
    pub fn pending_incoming(&self) -> usize {
        self.pending.len().saturating_sub(self.pending_quic)
    }

    /// Incoming QUIC connections still in their handshake.
    #[must_use]
    pub fn pending_quic(&self) -> usize {
        self.pending_quic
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
            self.pending_quic,
            self.inbound.len(),
            self.peer_of.len(),
            self.per_peer.len(),
            self.strangers,
        ];
        held.iter().all(|count| *count == 0) && self.listed.is_empty() && self.prefixes.is_empty()
    }
}

/// `held` is below `limit`, so one more fits. A limit of zero admits nothing.
pub(crate) fn below(held: usize, limit: u32) -> bool {
    u32::try_from(held).is_ok_and(|held| held < limit)
}

#[cfg(test)]
mod ipv6_tests;
#[cfg(test)]
mod listed_tests;
#[cfg(test)]
mod quic_tests;
#[cfg(test)]
mod reserve_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection_gate::test_support::{WIDE_BY_IPV4_24, gate_config};

    const LIMITS: GateLimits = GateLimits {
        max_pending_incoming: 3,
        max_pending_quic: 3,
        max_established_incoming: 2,
        max_established_per_peer: 2,
        max_incoming_per_prefix: 2,
        // Above the combined share, so the combined share is the rule that binds.
        max_pending_per_prefix: 3,
        // The shares of the IPv6 levels stay above every other one, so none binds here.
        ..WIDE_BY_IPV4_24
    };

    fn ledger_with(limits: GateLimits) -> ConnectionLedger {
        ConnectionLedger::from_config(gate_config(limits, []))
    }

    #[test]
    fn limits_within_a_smaller_total_have_no_share_above_it() {
        let node = GateLimits {
            max_pending_incoming: 128,
            max_pending_quic: 256,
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
        let mut ledger = ledger_with(LIMITS);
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
        let mut ledger = ledger_with(LIMITS);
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
        let mut ledger = ledger_with(LIMITS);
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
        let mut ledger = ledger_with(LIMITS);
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
        let mut ledger = ledger_with(LIMITS);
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
        let mut ledger = ledger_with(LIMITS);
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
        let mut ledger = ledger_with(LIMITS);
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
        let mut ledger = ledger_with(LIMITS);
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
        let mut ledger = ledger_with(LIMITS);
        assert_eq!(
            ledger.admit_established_inbound(id(1), PeerId::random()),
            Err(Refusal::NotPending)
        );
        assert!(ledger.is_empty());
    }

    #[test]
    fn an_address_without_an_ip_is_refused() {
        let mut ledger = ledger_with(LIMITS);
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
            let mut ledger = ledger_with(limits);
            assert!(ledger.admit_pending(id(1), &here()).is_err());
            assert!(ledger.is_empty());
        }
        let mut ledger = ledger_with(GateLimits {
            max_pending_quic: 0,
            ..LIMITS
        });
        assert_eq!(
            ledger.admit_pending(id(1), &from("/ip4/203.0.113.7/udp/40000/quic-v1")),
            Err(Refusal::PendingQuic)
        );
        assert!(ledger.is_empty());
        let mut ledger = ledger_with(GateLimits {
            max_established_per_peer: 0,
            ..LIMITS
        });
        assert_eq!(
            ledger.admit_established_outbound(id(1), PeerId::random()),
            Err(Refusal::PerPeer)
        );
    }
}
