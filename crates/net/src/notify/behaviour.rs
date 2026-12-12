// SPDX-License-Identifier: AGPL-3.0-only
//! The notify `NetworkBehaviour`, one implementation for the node and the client
//! (ADR 0036 section 5, "The stream layer"). It holds no per-connection state
//! of its own: each connection's handler counts its streams, and the behaviour
//! forwards what the handlers report and the owner's requests to open a stream.

use std::{
    collections::VecDeque,
    task::{Context, Poll},
};

use libp2p::{
    Multiaddr, PeerId,
    core::{Endpoint, transport::PortUse},
    swarm::{
        ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, NotifyHandler as Target,
        THandler, THandlerInEvent, THandlerOutEvent, ToSwarm,
    },
};
use pigeon_proto::mailbox_v1::notify::NotifyKind;

use super::{
    event::NotifyEvent,
    handler::{NotifyCommand, NotifyHandler},
};

/// Which end of the protocols a behaviour is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyRole {
    /// Serves both notify protocols: it offers them to the remote end and
    /// reports the streams it opens.
    Node,
    /// Opens streams and serves none: it offers no notify protocol.
    Client,
}

/// Negotiates the notify streams of a swarm. Compose it beside the request
/// behaviours; it never reads or writes a byte of a stream.
pub struct NotifyBehaviour {
    role: NotifyRole,
    pending: VecDeque<ToSwarm<NotifyEvent, NotifyCommand>>,
}

impl NotifyBehaviour {
    /// A behaviour of `role`.
    #[must_use]
    pub const fn new(role: NotifyRole) -> Self {
        Self {
            role,
            pending: VecDeque::new(),
        }
    }

    /// Asks to open a stream of `kind` on one connection, and on that one only
    /// (a notify stream runs on the connection of the reads, ADR 0036 rule 1).
    /// The answer is a [`NotifyEvent::Opened`] or a [`NotifyEvent::OpenFailed`]
    /// for the same connection.
    pub fn open_stream(&mut self, peer: PeerId, connection_id: ConnectionId, kind: NotifyKind) {
        self.pending.push_back(ToSwarm::NotifyHandler {
            peer_id: peer,
            handler: Target::One(connection_id),
            event: NotifyCommand::Open(kind),
        });
    }

    fn handler(
        &self,
        peer: PeerId,
        connection_id: ConnectionId,
        remote_addr: &Multiaddr,
    ) -> NotifyHandler {
        NotifyHandler::new(self.role, peer, connection_id, remote_addr.clone())
    }
}

impl NetworkBehaviour for NotifyBehaviour {
    type ConnectionHandler = NotifyHandler;
    type ToSwarm = NotifyEvent;

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        _local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(self.handler(peer, connection_id, remote_addr))
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        _role_override: Endpoint,
        _port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(self.handler(peer, connection_id, addr))
    }

    fn on_swarm_event(&mut self, _event: FromSwarm) {
        // The handlers hold every count and are dropped with their connection,
        // so no swarm event changes anything here.
    }

    fn on_connection_handler_event(
        &mut self,
        _peer: PeerId,
        _connection_id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        self.pending.push_back(ToSwarm::GenerateEvent(event));
    }

    fn poll(
        &mut self,
        _cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        match self.pending.pop_front() {
            Some(event) => Poll::Ready(event),
            None => Poll::Pending,
        }
    }
}
