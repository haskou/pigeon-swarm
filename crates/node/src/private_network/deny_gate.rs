// SPDX-License-Identifier: AGPL-3.0-only
//! The deny gate of a private network: a connection that is not direct TCP to or
//! from a known peer is denied before any handler exists (ADR 0003 section 3.3,
//! rules 1, 2, 4 and 10).
//!
//! It is the first field of [`PrivateBehaviour`](super::PrivateBehaviour): the
//! derived behaviour asks its fields in order and stops at the first refusal, so
//! no other field gives a handler to a connection that this gate denies.
//!
//! The gate knows no membership: it admits every peer that the TCP stack of the
//! network let in, which is every holder of the network key.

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

use super::tcp_address::{AddressRefusal, check_tcp_address};

/// Why the deny gate refused a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Denial {
    /// An address of the connection is not the direct TCP address of its peer.
    #[error("the connection does not run over plain TCP to its peer")]
    Address(#[source] AddressRefusal),
    /// A dial that names no peer: the answering node could be anyone.
    #[error("the dial names no expected peer")]
    NoExpectedPeer,
    /// A dial with no address: the swarm would take the addresses from another
    /// behaviour, which this gate would not see.
    #[error("the dial names no address")]
    NoAddress,
}

/// Denies every connection of a private network that is not direct TCP, in both
/// directions, and counts the denials.
#[derive(Debug, Default)]
pub struct DenyGate {
    denials: u64,
}

impl DenyGate {
    /// A gate that has denied nothing yet.
    #[must_use]
    pub const fn new() -> Self {
        Self { denials: 0 }
    }

    /// The connection attempts denied so far, one per attempt; the count stays
    /// at its largest value once it reaches it.
    #[must_use]
    pub const fn denials(&self) -> u64 {
        self.denials
    }

    /// Turns a refused verdict into the denial of the connection and counts it.
    fn settle(&mut self, verdict: Result<(), Denial>) -> Result<(), ConnectionDenied> {
        verdict.map_err(|denial| {
            self.denials = self.denials.saturating_add(1);
            tracing::debug!(
                error = &denial as &dyn std::error::Error,
                "connection denied by the private network"
            );
            ConnectionDenied::new(denial)
        })
    }
}

/// An incoming connection: the own end is a plain TCP address, and so is the
/// other end, which may name `peer` once the handshake has proved it.
fn judge_inbound(
    local: &Multiaddr,
    remote: &Multiaddr,
    peer: Option<PeerId>,
) -> Result<(), Denial> {
    check_tcp_address(local, None).map_err(Denial::Address)?;
    check_tcp_address(remote, peer).map_err(Denial::Address)
}

/// A dial: it names its peer and at least one address, and one bad address
/// refuses all of them.
fn judge_dial(peer: Option<PeerId>, addresses: &[Multiaddr]) -> Result<(), Denial> {
    if peer.is_none() {
        return Err(Denial::NoExpectedPeer);
    }
    if addresses.is_empty() {
        return Err(Denial::NoAddress);
    }
    addresses
        .iter()
        .try_for_each(|address| check_tcp_address(address, peer))
        .map_err(Denial::Address)
}

impl NetworkBehaviour for DenyGate {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = Infallible;

    fn handle_pending_inbound_connection(
        &mut self,
        _connection_id: ConnectionId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        self.settle(judge_inbound(local_addr, remote_addr, None))
    }

    fn handle_established_inbound_connection(
        &mut self,
        _connection_id: ConnectionId,
        peer: PeerId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.settle(judge_inbound(local_addr, remote_addr, Some(peer)))?;
        Ok(dummy::ConnectionHandler)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        _connection_id: ConnectionId,
        maybe_peer: Option<PeerId>,
        addresses: &[Multiaddr],
        _effective_role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        self.settle(judge_dial(maybe_peer, addresses))?;
        Ok(Vec::new())
    }

    /// The role and the use of the port change nothing: a dial that takes the
    /// role of the listener (hole punching) gets the same verdict.
    fn handle_established_outbound_connection(
        &mut self,
        _connection_id: ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        _role_override: Endpoint,
        _port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.settle(check_tcp_address(addr, Some(peer)).map_err(Denial::Address))?;
        Ok(dummy::ConnectionHandler)
    }

    /// The verdict rests on the addresses alone, so no event changes it.
    fn on_swarm_event(&mut self, _event: FromSwarm) {}

    /// Never called: the event type of the handler has no value.
    fn on_connection_handler_event(
        &mut self,
        _peer: PeerId,
        _connection_id: ConnectionId,
        _event: THandlerOutEvent<Self>,
    ) {
    }

    fn poll(
        &mut self,
        _cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        Poll::Pending
    }
}

#[cfg(test)]
mod tests;
