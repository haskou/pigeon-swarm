// SPDX-License-Identifier: AGPL-3.0-only
//! Connection limits of the node, as a `libp2p` behaviour: how many incoming connections
//! may be in their handshake (for TCP and for QUIC apart, over all sources and from one
//! source prefix), be established (with a reserve for the configured `--peer` nodes), be
//! held by one peer and by one source prefix. `libp2p-connection-limits` has no per-source
//! limit, so one behaviour counts them in a pure [`ledger::ConnectionLedger`]. A refused
//! connection is denied before any handler exists.
//! A private network keeps handshake slots for the addresses of its `--private-peer`
//! list ([`ListedSources`]): two for each address, TCP only, outside the shares of a
//! prefix (ADR 0021 section 2.0). Everyone else shares the slots that are left.
//! A connection that a peer made this node open counts as an incoming one
//! (ADR 0034 section 2.4). A connection through a circuit relay has caps of its own
//! ([`RelayedLedger`]).
//!
//! Not bounded here: what a QUIC handshake costs before the swarm learns of it (ADR 0003
//! section 3.3.1; the firewall rule of `docs/guide/node.md` bounds that). A spoofed Initial
//! gets a Retry packet from the transport and never comes here; a silent source with a real
//! address holds a QUIC slot for up to `--handshake-timeout-secs`. Threat model 2.9,
//! "Residual, QUIC listener turned on by its owner"; ADR 0021 section 2.0.

mod ledger;
mod listed_sources;
mod opened_by;
mod places;
mod relayed;
mod relayed_ledger;
mod source_levels;
mod source_prefix;

use std::{
    collections::HashSet,
    convert::Infallible,
    task::{Context, Poll},
    time::Instant,
};

use libp2p::{
    Multiaddr, PeerId,
    core::{Endpoint, transport::PortUse},
    swarm::{
        ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent,
        THandlerOutEvent, ToSwarm, dummy,
    },
};

pub(crate) use ledger::below;
pub use ledger::{ConnectionLedger, GateLimits, Refusal};
pub(crate) use listed_sources::HANDSHAKE_SLOTS_PER_LISTED_ADDRESS;
pub use listed_sources::ListedSources;
pub(crate) use opened_by::OpenedBy;
#[cfg(test)]
pub(crate) use opened_by::test_support::punched;
pub(crate) use places::Places;
pub use relayed::ConnectionPath;
pub(crate) use relayed::relay_of;
pub use relayed_ledger::RelayedLedger;
#[cfg(test)]
pub(crate) use source_levels::test_support::native_source;
pub(crate) use source_levels::{Level, LevelCaps, SourceLevels, has_key, prefix_at, source_fits};
pub(crate) use source_prefix::{IPV6_ALLOCATION_PREFIX_BITS, IPV6_SITE_PREFIX_BITS};
pub use source_prefix::{PrefixLengthError, PrefixLengths, SourceKeys, SourcePrefix};

/// What the gate is built from: the limits, the peer ids of the operator's `--peer`
/// list, which hold the reserve of established slots, and the addresses that hold
/// handshake slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateConfig {
    /// The connection limits.
    pub limits: GateLimits,
    /// The peer ids of the `--peer` list.
    pub configured_peers: HashSet<PeerId>,
    /// The addresses of the `--private-peer` list of one private network, which
    /// hold handshake slots. Empty on the public instance.
    pub listed_sources: ListedSources,
    /// Most QUIC connection attempts that wait for the node to accept them. The
    /// gate does not see them: the swarm builder hands the value to the QUIC
    /// transport, which drops an attempt beyond it with no answer, before any key
    /// exchange.
    pub max_waiting_quic: usize,
}

/// Refuses connections beyond [`GateLimits`]. Compose it first in the behaviour
/// of the public instance, so that nothing else sees a refused connection. In
/// the behaviour of a private network it is second, after
/// [`DenyGate`](crate::private_network::DenyGate): a connection of a form that
/// the network does not allow takes no slot.
pub struct ConnectionGate {
    ledger: ConnectionLedger,
    relayed: RelayedLedger,
}

impl ConnectionGate {
    /// A gate with no connection yet, under `gate`. Every instance of the node uses
    /// this one, so none can leave out the addresses that hold handshake slots.
    #[must_use]
    pub fn from_config(gate: GateConfig) -> Self {
        Self {
            ledger: ConnectionLedger::from_config(gate),
            relayed: RelayedLedger::default(),
        }
    }

    /// The connections the gate counts, for tests and status.
    #[must_use]
    pub const fn ledger(&self) -> &ConnectionLedger {
        &self.ledger
    }

    /// The connections through relays that the gate counts.
    #[must_use]
    pub const fn relayed(&self) -> &RelayedLedger {
        &self.relayed
    }

    /// Admits a dial of this node to `addresses` before it starts. A direct one is counted
    /// when its handshake is done.
    fn admit_own_dial(
        &mut self,
        connection: ConnectionId,
        addresses: &[Multiaddr],
    ) -> Result<(), Refusal> {
        let relayed =
            |address: &&Multiaddr| ConnectionPath::outbound(address) == ConnectionPath::Relayed;
        match (addresses.iter().find(relayed), addresses.len()) {
            (None, _) => Ok(()),
            (Some(circuit), 1) => self.relayed.admit_outgoing(connection, circuit),
            (Some(_), _) => Err(Refusal::RelayedBesideOthers),
        }
    }

    /// Admits a relayed connection that finished its handshake with `peer`. It counts among
    /// the connections of the peer too. A refusal leaves nothing behind.
    fn admit_relayed(&mut self, connection: ConnectionId, peer: PeerId) -> Result<(), Refusal> {
        self.relayed.admit_established(connection, peer)?;
        self.ledger
            .admit_established_outbound(connection, peer)
            .inspect_err(|_| self.relayed.forget(connection))
    }

    /// Gives back all that `connection` holds.
    fn forget(&mut self, connection: ConnectionId) {
        self.ledger.forget(connection);
        self.relayed.forget(connection);
    }
}

fn deny(refusal: Refusal) -> ConnectionDenied {
    tracing::debug!(%refusal, "connection refused by the connection gate");
    ConnectionDenied::new(refusal)
}

impl NetworkBehaviour for ConnectionGate {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = Infallible;

    fn handle_pending_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        match ConnectionPath::inbound(local_addr) {
            ConnectionPath::Direct => self.ledger.admit_pending(connection_id, remote_addr),
            ConnectionPath::Relayed => {
                self.relayed
                    .admit_incoming(connection_id, local_addr, Instant::now())
            }
        }
        .map_err(deny)
    }

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        local_addr: &Multiaddr,
        _remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        match ConnectionPath::inbound(local_addr) {
            ConnectionPath::Direct => self.ledger.admit_established_inbound(connection_id, peer),
            ConnectionPath::Relayed => self.admit_relayed(connection_id, peer),
        }
        .map_err(deny)?;
        Ok(dummy::ConnectionHandler)
    }

    /// A dial that a peer asked for does not start when no place is left for one
    /// more incoming connection, nor through a relay. It takes no handshake slot.
    fn handle_pending_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        maybe_peer: Option<PeerId>,
        addresses: &[Multiaddr],
        effective_role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        if opened_by::is_own_dial(effective_role) {
            self.admit_own_dial(connection_id, addresses)
        } else {
            self.ledger
                .check_dial_for_peer(maybe_peer.as_ref(), addresses)
        }
        .map_err(deny)?;
        Ok(Vec::new())
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        role_override: Endpoint,
        _port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let path = ConnectionPath::outbound(addr);
        match (opened_by::is_own_dial(role_override), path) {
            (true, ConnectionPath::Direct) => {
                self.ledger.admit_established_outbound(connection_id, peer)
            }
            (true, ConnectionPath::Relayed) => self.admit_relayed(connection_id, peer),
            (false, _) => self.ledger.admit_dialed_for_peer(connection_id, peer, addr),
        }
        .map_err(deny)?;
        Ok(dummy::ConnectionHandler)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::ConnectionClosed(closed) => self.forget(closed.connection_id),
            // The swarm reports a refusal by any behaviour, and a handshake
            // that failed, as a listen or dial failure.
            FromSwarm::ListenFailure(failed) => self.forget(failed.connection_id),
            FromSwarm::DialFailure(failed) => self.forget(failed.connection_id),
            // The relay client confirms its address at a relay when the relay grants the
            // reservation, and takes it back when the reservation ends.
            FromSwarm::ExternalAddrConfirmed(address) => {
                if let Some(relay) = relayed::relay_of(address.addr) {
                    self.relayed.reserved_at(relay);
                }
            }
            FromSwarm::ExternalAddrExpired(address) => {
                if let Some(relay) = relayed::relay_of(address.addr) {
                    self.relayed.lost(relay);
                }
            }
            // Every count is made in the handlers above, so no other event
            // (including a variant added to this non-exhaustive enum later)
            // changes one.
            _ => {}
        }
    }

    fn on_connection_handler_event(
        &mut self,
        _peer: PeerId,
        _connection_id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        match event {}
    }

    fn poll(
        &mut self,
        _cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        Poll::Pending
    }
}

#[cfg(test)]
mod dial_tests;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;
