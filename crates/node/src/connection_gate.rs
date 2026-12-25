// SPDX-License-Identifier: AGPL-3.0-only
//! Connection limits of the node, as a `libp2p` behaviour: how many incoming connections
//! may be in their handshake (over all sources and from one source prefix), be established
//! (with a reserve for the configured `--peer` nodes), be held by one peer and by one
//! source prefix. `libp2p-connection-limits` has no per-source limit, so one behaviour
//! counts them in a pure [`ledger::ConnectionLedger`]. A refused connection is denied
//! before any handler exists, so it costs no stream, buffer or task.
//!
//! Not bounded: the work before the swarm learns of a connection (a QUIC Initial pays the
//! handshake crypto first, ADR 0003 F10, ADR 0009 section 2.5 f; the node has no QUIC
//! listener unless its owner passes a QUIC address to `--listen`). The count holds for the
//! established stage, because a spoofed source never completes a handshake and so never
//! holds an established slot. It does not hold for the pending stage: a spoofed QUIC
//! Initial takes a slot before its handshake, and silent TCP connections come from real addresses;
//! both are held up to the handshake timeout (`--handshake-timeout-secs`, 5 s by
//! default). The reserve acts at the established stage only: a configured peer that dials
//! in still needs a handshake slot, and the node's own redial of its `--peer` list is not
//! counted by the pending pool. Threat model 2.9, "Handshake pool and established slots"
//! and "Residual, QUIC listener turned on by its owner"; ADR 0021 section 2.0.

mod ledger;
mod source_levels;
mod source_prefix;

use std::{
    collections::HashSet,
    convert::Infallible,
    task::{Context, Poll},
};

use libp2p::{
    Multiaddr, PeerId,
    core::{Endpoint, transport::PortUse},
    swarm::{
        ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent,
        THandlerOutEvent, ToSwarm, dummy,
    },
};

pub use ledger::{ConnectionLedger, GateLimits, Refusal};
#[cfg(test)]
pub(crate) use source_levels::test_support::native_source;
pub(crate) use source_levels::{Level, LevelCaps, SourceLevels, has_key, prefix_at};
pub(crate) use source_prefix::{IPV6_ALLOCATION_PREFIX_BITS, IPV6_SITE_PREFIX_BITS};
pub use source_prefix::{PrefixLengthError, PrefixLengths, SourceKeys, SourcePrefix};

/// What the gate is built from: the limits and the peer ids of the operator's
/// `--peer` list, which hold the reserve of established slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateConfig {
    /// The connection limits.
    pub limits: GateLimits,
    /// The peer ids of the `--peer` list.
    pub configured_peers: HashSet<PeerId>,
}

/// Refuses connections beyond [`GateLimits`]. Compose it first in the behaviour
/// of the public instance, so that nothing else sees a refused connection. In
/// the behaviour of a private network it is second, after
/// [`DenyGate`](crate::private_network::DenyGate): a connection of a form that
/// the network does not allow takes no slot.
pub struct ConnectionGate {
    ledger: ConnectionLedger,
}

impl ConnectionGate {
    /// A gate with no connection yet, under `limits`, with the reserve of
    /// established slots for `configured_peers`.
    #[must_use]
    pub fn new(limits: GateLimits, configured_peers: HashSet<PeerId>) -> Self {
        Self {
            ledger: ConnectionLedger::new(limits, configured_peers),
        }
    }

    /// The connections the gate counts, for tests and status.
    #[must_use]
    pub const fn ledger(&self) -> &ConnectionLedger {
        &self.ledger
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
        _local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        self.ledger
            .admit_pending(connection_id, remote_addr)
            .map_err(deny)
    }

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        _local_addr: &Multiaddr,
        _remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.ledger
            .admit_established_inbound(connection_id, peer)
            .map_err(deny)?;
        Ok(dummy::ConnectionHandler)
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        _addr: &Multiaddr,
        _role_override: Endpoint,
        _port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.ledger
            .admit_established_outbound(connection_id, peer)
            .map_err(deny)?;
        Ok(dummy::ConnectionHandler)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::ConnectionClosed(closed) => self.ledger.forget(closed.connection_id),
            // The swarm reports a refusal by any behaviour, and a handshake
            // that failed, as a listen or dial failure.
            FromSwarm::ListenFailure(failed) => self.ledger.forget(failed.connection_id),
            FromSwarm::DialFailure(failed) => self.ledger.forget(failed.connection_id),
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
