// SPDX-License-Identifier: AGPL-3.0-only
//! The bulk `NetworkBehaviour`: it builds the handler of each connection and
//! forwards the owner's requests and what the handlers report.

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Weak},
    task::{Context, Poll},
};

use libp2p::{
    Multiaddr, PeerId, StreamProtocol,
    core::{ConnectedPoint, Endpoint, transport::PortUse},
    swarm::{
        ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, NotifyHandler, THandler,
        THandlerInEvent, THandlerOutEvent, ToSwarm,
    },
};
use tokio::sync::Semaphore;

use super::{
    event::BulkEvent,
    handler::{BulkCommand, BulkHandler},
    inbound::InboundStreams,
    limits::BulkLimits,
    outbound::OutboundPlaces,
};

/// Negotiates and counts the bulk streams of a swarm. It never reads or writes
/// a byte of a stream.
///
/// The owner takes the events in its swarm loop and gives each stream to a
/// task. It never waits in that loop: a full event channel stops the handlers
/// of every connection.
pub struct BulkBehaviour {
    protocols: Vec<StreamProtocol>,
    limits: BulkLimits,
    /// The inbound places that all connections share.
    places_in_all: Arc<Semaphore>,
    /// The inbound places of each connection, which its handler keeps alive.
    pub(super) connections: HashMap<ConnectionId, Weak<Semaphore>>,
    pending: VecDeque<ToSwarm<BulkEvent, BulkCommand>>,
}

impl BulkBehaviour {
    /// A behaviour that offers `protocols` on every direct connection, all of
    /// them under one set of `limits`.
    #[must_use]
    pub fn new(protocols: Vec<StreamProtocol>, limits: BulkLimits) -> Self {
        Self {
            protocols,
            limits,
            places_in_all: Arc::new(Semaphore::new(limits.in_all())),
            connections: HashMap::new(),
            pending: VecDeque::new(),
        }
    }

    /// Asks to open a stream of `protocol` on one connection. The answer is a
    /// [`BulkEvent::Opened`] or a [`BulkEvent::OpenFailed`] for the same
    /// connection, or none when the connection ends first.
    pub fn open_stream(
        &mut self,
        peer: PeerId,
        connection_id: ConnectionId,
        protocol: StreamProtocol,
    ) {
        self.pending.push_back(ToSwarm::NotifyHandler {
            peer_id: peer,
            handler: NotifyHandler::One(connection_id),
            event: BulkCommand::Open(protocol),
        });
    }

    /// The inbound places of one connection that are taken; none for a
    /// connection that ended. A stream that has its place there and waits for
    /// one of the behaviour counts too.
    #[must_use]
    pub fn held(&self, connection_id: ConnectionId) -> usize {
        self.connections
            .get(&connection_id)
            .and_then(Weak::upgrade)
            .map_or(0, |places| {
                self.limits.per_connection() - places.available_permits()
            })
    }

    /// The inbound streams that are accepted now, over all connections.
    #[must_use]
    pub fn held_in_all(&self) -> usize {
        self.limits.in_all() - self.places_in_all.available_permits()
    }

    fn handler(
        &mut self,
        peer: PeerId,
        connection_id: ConnectionId,
        made: &ConnectedPoint,
    ) -> BulkHandler {
        let places = Arc::new(Semaphore::new(self.limits.per_connection()));
        // Handlers go without a word here, also those of a connection that
        // another behaviour denied, so the map is cleaned as it grows.
        self.connections
            .retain(|_, places| places.strong_count() > 0);
        self.connections
            .insert(connection_id, Arc::downgrade(&places));
        let stall_timeout = self.limits.stall_timeout();
        BulkHandler::new(
            peer,
            connection_id,
            made.is_relayed(),
            self.protocols.clone(),
            InboundStreams::new(places, Arc::clone(&self.places_in_all), stall_timeout),
            OutboundPlaces::new(self.limits.per_connection(), stall_timeout),
        )
    }
}

impl NetworkBehaviour for BulkBehaviour {
    type ConnectionHandler = BulkHandler;
    type ToSwarm = BulkEvent;

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let made = ConnectedPoint::Listener {
            local_addr: local_addr.clone(),
            send_back_addr: remote_addr.clone(),
        };
        Ok(self.handler(peer, connection_id, &made))
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        role_override: Endpoint,
        port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let made = ConnectedPoint::Dialer {
            address: addr.clone(),
            role_override,
            port_use,
        };
        Ok(self.handler(peer, connection_id, &made))
    }

    fn on_swarm_event(&mut self, _event: FromSwarm) {
        // A handler gives every place back when it is dropped with its
        // connection, so no swarm event changes anything here.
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
