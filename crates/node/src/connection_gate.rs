// SPDX-License-Identifier: AGPL-3.0-only
//! Connection limits of the node, as a `libp2p` behaviour: how many incoming connections
//! may be in their handshake, be established, be held by one peer and by one source
//! prefix. `libp2p-connection-limits` has no per-source limit, so one behaviour counts
//! all four in a pure [`ledger::ConnectionLedger`]. A refused connection is denied before
//! any handler exists, so it costs no stream, buffer or task.
//!
//! Not bounded: the work before the swarm learns of a connection (a QUIC Initial pays the
//! handshake crypto first, ADR 0003 F10, ADR 0009 section 2.5 f; the node has no QUIC
//! listener unless its owner passes a QUIC address to `--listen`). The count holds for the
//! established stage, because a spoofed source never completes a handshake and so never
//! holds an established slot. It does not hold for the pending stage: a spoofed QUIC
//! Initial takes a slot before its handshake (held up to 5 s), and silent TCP holders are
//! real addresses (10 s). Spec section 4.5, "Residual, half-open and established
//! connections" and "Residual, QUIC listener turned on by its owner".

mod ledger;
mod source_prefix;

use std::{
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
pub use source_prefix::{PrefixLengthError, PrefixLengths, SourcePrefix};

/// Refuses connections beyond [`GateLimits`]. Compose it first in a swarm's
/// behaviour so that nothing else sees a refused connection.
pub struct ConnectionGate {
    ledger: ConnectionLedger,
}

impl ConnectionGate {
    /// A gate with no connection yet, under `limits`.
    #[must_use]
    pub fn new(limits: GateLimits) -> Self {
        Self {
            ledger: ConnectionLedger::new(limits),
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
