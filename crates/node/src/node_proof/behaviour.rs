// SPDX-License-Identifier: AGPL-3.0-only
//! The behaviour that gates the others by the class of each connection (ADR
//! 0034 section 2.4). [`NodeProofGate`] wraps the behaviours whose streams it
//! gates and, per connection:
//!
//! 1. refuses the connection before any handler exists when the remote `PeerId`
//!    is not the one encoding of a canonical key that is not of small order,
//!    whatever the class the connection would get;
//! 2. builds a [`ProofHandler`] whose proof role comes from the security role of
//!    this node (`role_override` on an outbound connection, listener on an
//!    inbound one), never from the direction alone;
//! 3. keeps the class that the handler reports, closes the connection when it
//!    becomes `Closed`, answers [`NodeProofGate::class_of`], and reports the
//!    one moment a connection becomes `Node` as [`GateEvent::NodeVerified`].
//!
//! A refused connection is closed with no reason bytes; no stream of a node
//! protocol ever opens on it (ADR 0034 section 2.5).

use std::{
    collections::{HashMap, VecDeque},
    task::{Context, Poll},
};

use libp2p::{
    Multiaddr, PeerId,
    core::{Endpoint, transport::PortUse},
    swarm::{
        CloseConnection, ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler,
        THandlerInEvent, THandlerOutEvent, ToSwarm,
    },
};
use pigeon_crypto::node_pow::NodeProof;

use super::{
    class::{ClassState, ConnectionClass, ProofRole, proof_role},
    handler::{Event, ProofHandler, Remote},
    peer_key::node_key_of,
};
use crate::{config::NodeProofPolicy, connection_gate::ConnectionPath};

/// What the gate reports to the swarm: an event of the gated behaviours, or the
/// proof of a connection.
#[derive(Debug)]
pub enum GateEvent<E> {
    /// An event of one of the gated behaviours.
    Inner(E),
    /// A proof of work verified on `connection`, which became
    /// [`ConnectionClass::Node`]: once per connection, never for a connection
    /// that closed first.
    NodeVerified {
        /// The peer whose proof verified.
        peer: PeerId,
        /// The connection the proof verified on.
        connection: ConnectionId,
    },
}

/// The gate around the behaviours `B`.
pub struct NodeProofGate<B> {
    inner: B,
    policy: NodeProofPolicy,
    own: NodeProof,
    classes: HashMap<ConnectionId, ConnectionClass>,
    closing: VecDeque<(PeerId, ConnectionId)>,
    verified: VecDeque<(PeerId, ConnectionId)>,
}

impl<B> NodeProofGate<B> {
    /// The gate with this node's own verified proof and the two values of the
    /// exchange.
    #[must_use]
    pub fn new(inner: B, policy: NodeProofPolicy, own: NodeProof) -> Self {
        Self {
            inner,
            policy,
            own,
            classes: HashMap::new(),
            closing: VecDeque::new(),
            verified: VecDeque::new(),
        }
    }

    /// The class of `connection`; `None` for a connection the gate does not hold.
    #[must_use]
    pub fn class_of(&self, connection: ConnectionId) -> Option<ConnectionClass> {
        self.classes.get(&connection).copied()
    }

    /// Gives `connection` a class with no exchange behind it.
    #[cfg(test)]
    pub(crate) fn set_class(&mut self, connection: ConnectionId, class: ConnectionClass) {
        self.classes.insert(connection, class);
    }

    /// The gated behaviours.
    #[must_use]
    pub const fn inner(&self) -> &B {
        &self.inner
    }

    /// The gated behaviours, for the answers of the node.
    pub const fn inner_mut(&mut self) -> &mut B {
        &mut self.inner
    }

    /// The handler of a connection that was admitted: its class is undecided
    /// until the exchange or a client stream decides it.
    fn handler<H: libp2p::swarm::ConnectionHandler>(
        &mut self,
        connection: ConnectionId,
        peer: PeerId,
        key: [u8; 32],
        inner: H,
        state: ClassState,
    ) -> ProofHandler<H> {
        self.classes.insert(connection, state.class());
        let remote = Remote {
            peer,
            key,
            accepted: self.policy.accepted,
            own: self.own,
        };
        ProofHandler::new(inner, state, remote, self.policy.deadline)
    }
}

/// The key of `peer`, or the refusal of the connection.
fn remote_key(peer: PeerId) -> Result<[u8; 32], ConnectionDenied> {
    node_key_of(&peer).map_err(|refusal| {
        tracing::debug!(%peer, ?refusal, "connection refused: the PeerId is not a node key");
        ConnectionDenied::new(refusal)
    })
}

impl<B: NetworkBehaviour> NetworkBehaviour for NodeProofGate<B> {
    type ConnectionHandler = ProofHandler<THandler<B>>;
    type ToSwarm = GateEvent<B::ToSwarm>;

    fn handle_pending_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        self.inner
            .handle_pending_inbound_connection(connection_id, local_addr, remote_addr)
    }

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let key = remote_key(peer)?;
        let inner = self.inner.handle_established_inbound_connection(
            connection_id,
            peer,
            local_addr,
            remote_addr,
        )?;
        let path = ConnectionPath::inbound(local_addr);
        let state = ClassState::new(true, ProofRole::Answers, path);
        Ok(self.handler(connection_id, peer, key, inner, state))
    }

    fn handle_pending_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        maybe_peer: Option<PeerId>,
        addresses: &[Multiaddr],
        effective_role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        self.inner.handle_pending_outbound_connection(
            connection_id,
            maybe_peer,
            addresses,
            effective_role,
        )
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        role_override: Endpoint,
        port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let key = remote_key(peer)?;
        let inner = self.inner.handle_established_outbound_connection(
            connection_id,
            peer,
            addr,
            role_override,
            port_use,
        )?;
        let path = ConnectionPath::outbound(addr);
        let state = ClassState::new(false, proof_role(role_override), path);
        Ok(self.handler(connection_id, peer, key, inner, state))
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        if let FromSwarm::ConnectionClosed(closed) = &event {
            self.classes.remove(&closed.connection_id);
            self.verified
                .retain(|(_, connection)| *connection != closed.connection_id);
        }
        self.inner.on_swarm_event(event);
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    fn on_connection_handler_event(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        match event {
            Event::Inner(event) => {
                self.inner
                    .on_connection_handler_event(peer_id, connection_id, event);
            }
            Event::Class(class) => {
                if let Some(held) = self.classes.get_mut(&connection_id) {
                    let was = std::mem::replace(held, class);
                    if class == ConnectionClass::Node && was != ConnectionClass::Node {
                        self.verified.push_back((peer_id, connection_id));
                    }
                }
                match class {
                    ConnectionClass::Closed => self.closing.push_back((peer_id, connection_id)),
                    ConnectionClass::Undecided
                    | ConnectionClass::NodePending
                    | ConnectionClass::Node
                    | ConnectionClass::Client => {}
                }
            }
        }
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        if let Some((peer_id, connection_id)) = self.closing.pop_front() {
            return Poll::Ready(ToSwarm::CloseConnection {
                peer_id,
                connection: CloseConnection::One(connection_id),
            });
        }
        if let Some((peer, connection)) = self.verified.pop_front() {
            return Poll::Ready(ToSwarm::GenerateEvent(GateEvent::NodeVerified {
                peer,
                connection,
            }));
        }
        self.inner
            .poll(cx)
            .map(|to_swarm| to_swarm.map_out(GateEvent::Inner))
    }
}

#[cfg(test)]
mod tests;
