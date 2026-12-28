// SPDX-License-Identifier: AGPL-3.0-only
//! Hole punching: two nodes that meet through a relay agree to connect to each other at the
//! same moment, over TCP only (networks design section 4.3.5). The released `libp2p-dcutr`
//! speaks the protocol; what a peer may make this node do is decided here.
//!
//! [`addresses`] judges the addresses that a peer names and [`own`] picks those that this
//! node names. The node that was asked opens the exchange, the one that asked takes it.
//! A relayed connection ends as soon as its punch has a result, and the punch can wait a
//! little longer: for a dial that runs, or for the proof of work on the direct connection.
//! A socket alone is no result.

use std::{
    collections::{HashMap, VecDeque},
    task::{Context, Poll},
    time::Instant,
};

use libp2p::{
    Multiaddr, PeerId,
    core::{Endpoint, transport::PortUse},
    dcutr,
    swarm::{
        CloseConnection, ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour,
        NewExternalAddrCandidate, NotifyHandler, THandler, THandlerInEvent, THandlerOutEvent,
        ToSwarm,
        behaviour::{ConnectionClosed, ConnectionEstablished, DialFailure},
    },
};
use pigeon_net::dial_filter::DialPolicy;

use crate::{
    connection_gate::ConnectionPath,
    registry::rate::{RegisterLimiter, RegisterRate},
};
use circuits::Circuit;
use handler::{Command, PunchHandler, Report};
use own::OwnAddresses;

pub mod addresses;
mod circuits;
mod handler;
pub mod own;

/// Requests of others that this node takes part in one after the other after a rest, over
/// all relays. Each can make it dial four addresses three times.
const BURST_OF_REQUESTS: u32 = 8;
/// Requests of others in an hour: 6 a minute.
const REQUESTS_PER_HOUR: u32 = 360;

/// What hole punching takes from the configuration of the node.
#[derive(Clone, Debug, Default)]
pub struct PunchRules {
    /// Which addresses this node dials.
    pub policy: DialPolicy,
    /// The addresses at which others reach this node, as its operator named them.
    pub public_addresses: Vec<Multiaddr>,
}

/// The punch of one relayed connection has a result: told once for each relayed connection
/// that finished its security handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PunchEnded {
    /// The peer at the other end of the relayed connection.
    pub peer: PeerId,
    /// Whether a direct connection to the peer is open on which its proof of work verified.
    pub direct: bool,
}

/// An open direct connection.
struct Direct {
    peer: PeerId,
    is_proven: bool,
}

/// The behaviour of hole punching. It stands behind the connection gate, which sees each
/// dial first, and after every other behaviour, so none refuses a connection that it knows.
pub struct Punching {
    local: PeerId,
    policy: DialPolicy,
    own: OwnAddresses,
    circuits: HashMap<ConnectionId, Circuit>,
    direct: HashMap<ConnectionId, Direct>,
    /// The share of the requests of others. `None` would take part in no request.
    requests: Option<RegisterLimiter>,
    events: VecDeque<ToSwarm<PunchEnded, Command>>,
}

impl Punching {
    /// No connection yet, for the node `local`.
    #[must_use]
    pub fn new(local: PeerId, rules: PunchRules) -> Self {
        let rate = RegisterRate::new(BURST_OF_REQUESTS, REQUESTS_PER_HOUR);
        Self {
            local,
            policy: rules.policy,
            own: OwnAddresses::new(local, rules),
            circuits: HashMap::new(),
            direct: HashMap::new(),
            requests: rate.ok().map(|rate| RegisterLimiter::new(rate, 1)),
            events: VecDeque::new(),
        }
    }

    /// The proof of work of the peer verified on `connection` at `now`. `has_room` is whether
    /// the gate takes one more incoming connection of this peer.
    pub fn proven(&mut self, connection: ConnectionId, has_room: bool, now: Instant) {
        self.own.proven(connection);
        if let Some(direct) = self.direct.get_mut(&connection) {
            direct.is_proven = true;
            let peer = direct.peer;
            self.met(peer);
        } else if self.may_start(connection, has_room, now) {
            self.tell(connection, Command::Start);
        } else {
            self.stop(connection);
        }
    }

    /// The peer of `connection` says that it sees this node at `address`.
    pub fn reported(&mut self, connection: ConnectionId, address: &Multiaddr) {
        self.own.reported(connection, address);
    }

    /// The addresses that this node would name to a peer now.
    #[cfg(test)]
    pub(crate) fn names(&self) -> Vec<Multiaddr> {
        self.own.to_name()
    }

    /// How many entries all tables hold: none when no connection is open.
    #[must_use]
    pub fn held(&self) -> usize {
        self.circuits.len() + self.direct.len() + self.own.held()
    }

    /// Whether the punch of the relayed `connection` may start: this node has an address to
    /// name and no proven direct connection yet. What a peer asks for also needs `has_room`
    /// and takes one of the requests of this moment, last and only when all else fits.
    fn may_start(&mut self, connection: ConnectionId, has_room: bool, now: Instant) -> bool {
        let Some(circuit) = self.circuits.get(&connection) else {
            return false;
        };
        if self.is_direct(circuit.peer) || !circuit.has_address {
            return false;
        }
        !circuit.was_asked
            || (has_room
                && self
                    .requests
                    .as_mut()
                    .is_some_and(|requests| requests.admit(None, now)))
    }

    /// Whether a direct connection to `peer` is open on which its proof verified.
    fn is_direct(&self, peer: PeerId) -> bool {
        self.direct
            .values()
            .any(|direct| direct.peer == peer && direct.is_proven)
    }

    /// The instance of the library for a new connection with this `path`. Only that of a
    /// relayed one is kept: for a direct one the library gives a handler that does nothing.
    fn library(&self, path: ConnectionPath) -> (dcutr::Behaviour, bool) {
        let named = match path {
            ConnectionPath::Direct => Vec::new(),
            ConnectionPath::Relayed => self.own.to_name(),
        };
        let mut library = dcutr::Behaviour::new(self.local);
        for addr in &named {
            let candidate = NewExternalAddrCandidate { addr };
            library.on_swarm_event(FromSwarm::NewExternalAddrCandidate(candidate));
        }
        (library, !named.is_empty())
    }

    fn tell(&mut self, connection: ConnectionId, command: Command) {
        if let Some(circuit) = self.circuits.get(&connection) {
            self.events.push_back(ToSwarm::NotifyHandler {
                peer_id: circuit.peer,
                handler: NotifyHandler::One(connection),
                event: command,
            });
        }
    }

    /// Closes the relayed `connection`. Its punch has a result now, or when the direct
    /// connection that it waits for has one.
    fn stop(&mut self, connection: ConnectionId) {
        let Some(circuit) = self.circuits.get_mut(&connection) else {
            return;
        };
        if !circuit.is_over {
            circuit.end();
            self.events.push_back(ToSwarm::CloseConnection {
                peer_id: circuit.peer,
                connection: CloseConnection::One(connection),
            });
        }
        if circuit.waits() {
            return;
        }
        let peer = circuit.peer;
        self.circuits.remove(&connection);
        let ended = PunchEnded {
            peer,
            direct: self.is_direct(peer),
        };
        self.events.push_back(ToSwarm::GenerateEvent(ended));
    }

    /// `peer` proved itself on a direct connection: every punch with it is over.
    fn met(&mut self, peer: PeerId) {
        let with_peer = self.circuits.iter_mut();
        let with_peer = with_peer.filter(|(_, circuit)| circuit.peer == peer);
        let ended: Vec<_> = with_peer
            .map(|(connection, circuit)| {
                circuit.settled();
                *connection
            })
            .collect();
        for connection in ended {
            self.stop(connection);
        }
    }

    /// The relayed connection whose punch opens or opened the direct `connection`.
    fn punch_of(&mut self, connection: ConnectionId) -> Option<(ConnectionId, &mut Circuit)> {
        self.circuits
            .iter_mut()
            .find(|(_, circuit)| circuit.owns(connection))
            .map(|(circuit_id, circuit)| (*circuit_id, circuit))
    }

    /// The instance of the library for the relayed `connection` asks for `event`.
    fn on_library_event(
        &mut self,
        connection: ConnectionId,
        event: ToSwarm<dcutr::Event, THandlerInEvent<dcutr::Behaviour>>,
    ) {
        match event {
            ToSwarm::Dial { opts } => {
                if let Some(circuit) = self.circuits.get_mut(&connection) {
                    circuit.wants(opts);
                }
            }
            ToSwarm::NotifyHandler { event, .. } => {
                self.tell(connection, Command::Library(event));
            }
            // It hears of no connection that opened, so it only tells that it gave up.
            ToSwarm::GenerateEvent(_) => self.stop(connection),
            _ => {}
        }
    }

    fn on_opened(&mut self, opened: ConnectionEstablished) {
        self.own.opened(opened.connection_id, opened.endpoint);
        if ConnectionPath::at(opened.endpoint) == ConnectionPath::Direct {
            let direct = Direct {
                peer: opened.peer_id,
                is_proven: false,
            };
            self.direct.insert(opened.connection_id, direct);
        }
    }

    fn on_closed(&mut self, closed: ConnectionClosed) {
        let connection = closed.connection_id;
        self.own.closed(connection);
        self.direct.remove(&connection);
        if let Some(circuit) = self.circuits.get_mut(&connection) {
            circuit.end();
            self.stop(connection);
        } else if let Some((relayed, circuit)) = self.punch_of(connection) {
            circuit.settled();
            self.stop(relayed);
        }
    }

    fn on_dial_failure(&mut self, failed: DialFailure) {
        let Some((relayed, circuit)) = self.punch_of(failed.connection_id) else {
            return;
        };
        circuit.settled();
        if circuit.may_try_again(failed.error) {
            circuit
                .library
                .on_swarm_event(FromSwarm::DialFailure(failed));
        } else {
            self.stop(relayed);
        }
    }
}

impl NetworkBehaviour for Punching {
    type ConnectionHandler = PunchHandler;
    type ToSwarm = PunchEnded;

    fn handle_established_inbound_connection(
        &mut self,
        connection: ConnectionId,
        peer: PeerId,
        local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let path = ConnectionPath::inbound(local);
        let (mut library, has_address) = self.library(path);
        let handler =
            library.handle_established_inbound_connection(connection, peer, local, remote)?;
        if path == ConnectionPath::Relayed {
            let circuit = Circuit::new(peer, true, has_address, library);
            self.circuits.insert(connection, circuit);
        }
        Ok(PunchHandler::new(handler, path))
    }

    /// The addresses that a peer named for a dial of this behaviour, before a socket exists.
    /// The dials of the others pass.
    fn handle_pending_outbound_connection(
        &mut self,
        connection: ConnectionId,
        _peer: Option<PeerId>,
        addresses: &[Multiaddr],
        _role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        let (policy, own) = (self.policy, self.own.known());
        let ipv6 = self.own.check_ipv6(addresses);
        if let Some((_, circuit)) = self.punch_of(connection) {
            circuit
                .check(addresses, policy, &own)
                .and(ipv6)
                .map_err(ConnectionDenied::new)?;
        }
        Ok(Vec::new())
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection: ConnectionId,
        peer: PeerId,
        address: &Multiaddr,
        role: Endpoint,
        port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let path = ConnectionPath::outbound(address);
        let (mut library, has_address) = self.library(path);
        let handler = library
            .handle_established_outbound_connection(connection, peer, address, role, port_use)?;
        if path == ConnectionPath::Relayed {
            let circuit = Circuit::new(peer, false, has_address, library);
            self.circuits.insert(connection, circuit);
        }
        Ok(PunchHandler::new(handler, path))
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::NewListenAddr(new) => self.own.listens(new.addr),
            FromSwarm::ExpiredListenAddr(expired) => self.own.stops_listening(expired.addr),
            FromSwarm::ConnectionEstablished(opened) => self.on_opened(opened),
            FromSwarm::ConnectionClosed(closed) => self.on_closed(closed),
            FromSwarm::DialFailure(failed) => self.on_dial_failure(failed),
            // The addresses that some peer reported come here too, and count for nothing:
            // the node hands over the reports of the peers that have a say.
            _ => {}
        }
    }

    fn on_connection_handler_event(
        &mut self,
        peer: PeerId,
        connection: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        match event {
            Report::TooManyTries => self.stop(connection),
            Report::Library(event) => {
                if let Some(circuit) = self.circuits.get_mut(&connection) {
                    circuit
                        .library
                        .on_connection_handler_event(peer, connection, event);
                }
            }
        }
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        loop {
            if let Some(event) = self.events.pop_front() {
                return Poll::Ready(event);
            }
            // The swarm starts it at once and asks for its addresses while its connection is
            // known here. A dial that waited in the queue above could outlive that.
            if let Some(opts) = self.circuits.values_mut().find_map(Circuit::next_dial) {
                return Poll::Ready(ToSwarm::Dial { opts });
            }
            let asks = self.circuits.iter_mut().find_map(|(connection, circuit)| {
                match circuit.library.poll(cx) {
                    Poll::Ready(event) => Some((*connection, event)),
                    Poll::Pending => None,
                }
            });
            let Some((connection, event)) = asks else {
                return Poll::Pending;
            };
            self.on_library_event(connection, event);
        }
    }
}

#[cfg(test)]
mod dial_tests;
#[cfg(test)]
mod tests;
