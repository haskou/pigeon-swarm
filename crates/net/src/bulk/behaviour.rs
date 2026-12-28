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
    handler::{BulkCommand, BulkHandler, Offered},
    inbound::InboundStreams,
    limits::BulkLimits,
    outbound::OutboundPlaces,
    relay_places::RelayPlaces,
};

/// The places of one connection, which its handler keeps alive.
pub(super) struct ConnectionPlaces {
    inbound: Weak<Semaphore>,
    /// None on a connection through a relay, which has no place to give.
    outbound: Weak<OutboundPlaces>,
}

/// Negotiates and counts the bulk streams of a swarm. It never reads or writes
/// a byte of a stream.
///
/// The owner takes the events in its swarm loop and gives each stream to a
/// task. It never waits in that loop: a full event channel stops the handlers
/// of every connection.
pub struct BulkBehaviour {
    protocols: Vec<StreamProtocol>,
    /// Those of `protocols` whose streams never wait for a place.
    prompt: Vec<StreamProtocol>,
    limits: BulkLimits,
    /// The inbound places that all connections share.
    places_in_all: Arc<Semaphore>,
    pub(super) connections: HashMap<ConnectionId, ConnectionPlaces>,
    pending: VecDeque<ToSwarm<BulkEvent, BulkCommand>>,
}

impl BulkBehaviour {
    /// A behaviour that offers `protocols` on every direct connection, all of
    /// them under one set of `limits`.
    #[must_use]
    pub fn new(protocols: Vec<StreamProtocol>, limits: BulkLimits) -> Self {
        Self {
            protocols,
            prompt: Vec::new(),
            limits,
            places_in_all: Arc::new(Semaphore::new(limits.in_all())),
            connections: HashMap::new(),
            pending: VecDeque::new(),
        }
    }

    /// The same behaviour, in which an inbound stream of `protocol` never waits: one that
    /// finds no place comes as [`BulkEvent::Full`], so that its opener can be told.
    #[must_use]
    pub fn telling_when_full(mut self, protocol: StreamProtocol) -> Self {
        self.prompt.push(protocol);
        self
    }

    /// Keeps a connection open while nothing runs on it, or leaves it to the idle timeout
    /// again. A connection is left to that timeout unless this is called.
    pub fn keep_open(&mut self, peer: PeerId, connection_id: ConnectionId, keep: bool) {
        self.pending.push_back(ToSwarm::NotifyHandler {
            peer_id: peer,
            handler: NotifyHandler::One(connection_id),
            event: BulkCommand::KeepOpen(keep),
        });
    }

    /// Offers `protocol` too, on every direct connection that is made from now on.
    pub fn offer(&mut self, protocol: StreamProtocol) {
        self.protocols.push(protocol);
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

    /// Takes `places` of the outbound places of one connection for the streams that a relay
    /// needs there, all of them or none. `None` for a connection that has not so many free
    /// places, that ended, that runs through a relay itself or that is unknown.
    #[must_use]
    pub fn take_for_relay(
        &self,
        connection_id: ConnectionId,
        places: usize,
    ) -> Option<RelayPlaces> {
        let connection = self.connections.get(&connection_id)?;
        connection.outbound.upgrade()?.try_take_for_relay(places)
    }

    /// The inbound places of one connection that are taken; none for a
    /// connection that ended. A stream that has its place there and waits for
    /// one of the behaviour counts too.
    #[cfg(test)]
    pub(super) fn held(&self, connection_id: ConnectionId) -> usize {
        self.connections
            .get(&connection_id)
            .and_then(|places| places.inbound.upgrade())
            .map_or(0, |places| {
                self.limits.per_connection() - places.available_permits()
            })
    }

    /// The inbound streams that are accepted now, over all connections.
    #[cfg(test)]
    pub(super) fn held_in_all(&self) -> usize {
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
            .retain(|_, places| places.inbound.strong_count() > 0);
        let stall_timeout = self.limits.stall_timeout();
        let per_connection = self.limits.per_connection();
        let outbound = Arc::new(OutboundPlaces::new(per_connection, stall_timeout));
        let held = ConnectionPlaces {
            inbound: Arc::downgrade(&places),
            outbound: if made.is_relayed() {
                Weak::new()
            } else {
                Arc::downgrade(&outbound)
            },
        };
        self.connections.insert(connection_id, held);
        BulkHandler::new(
            peer,
            connection_id,
            made.is_relayed(),
            Offered {
                protocols: self.protocols.clone(),
                prompt: self.prompt.clone(),
            },
            InboundStreams::new(places, Arc::clone(&self.places_in_all), stall_timeout),
            outbound,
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
