// SPDX-License-Identifier: AGPL-3.0-only
//! What the swarm loop does on a node that others may not reach: it asks relays for a
//! reservation, and it dials the peers of its operator that stand behind a relay (networks
//! design section 4.3.5). The bulk places for both are taken here, before a stream opens. Once
//! the peer of such a connection proved itself, the two try to connect directly.

use std::{collections::HashSet, time::Instant};

use libp2p::{
    Multiaddr, PeerId,
    core::{ConnectedPoint, transport::ListenerId},
    relay::HOP_PROTOCOL_NAME,
    swarm::{ConnectionId, StreamProtocol},
};
use pigeon_net::bulk::RelayPlaces;

use super::Node;
use crate::{
    bootstrap::Dial,
    config::{Config, RelayClient},
    connection_gate::ConnectionPath,
    node_proof::ConnectionClass,
    peer_cache::pinned_peer,
    punch::PunchEnded,
    relay::{
        circuit_dials::{CircuitDial, CircuitDials, PLACES_OF_A_CIRCUIT, Way},
        limits::MIN_STREAMS,
        reachability::Reachability,
        reservations::{PLACES_OF_A_RESERVATION, Reservations},
    },
};

/// Whether `address` leads to its peer through a relay.
pub(super) fn is_behind_a_relay(address: &Multiaddr) -> bool {
    ConnectionPath::outbound(address) == ConnectionPath::Relayed
}

/// What this node knows and holds as one that others may not reach.
pub(super) struct RelayGuest {
    reachability: Reachability,
    reservations: Reservations<RelayPlaces>,
    circuits: CircuitDials<RelayPlaces>,
}

impl RelayGuest {
    /// No connection yet. A node that runs a relay itself asks nobody: the address at another
    /// relay would turn its own relay on. Says in the log what the options leave out.
    pub(super) fn new(config: &Config, client: &RelayClient) -> Self {
        let has_address = config.relay.relay_server || !client.public_addresses.is_empty();
        let reachability = Reachability::new(has_address);
        let addresses = config.peers.iter().map(|peer| &peer.addr);
        let behind = addresses.filter(|address| is_behind_a_relay(address));
        let circuits = CircuitDials::new(behind.clone());
        if circuits.count() < behind.count() {
            tracing::warn!(
                "a --peer behind a relay is never dialed: its address has to end in \
                 /p2p/<relay>/p2p-circuit/p2p/<peer>"
            );
        }
        let uses_relays = circuits.count() > 0 || (client.relays > 0 && !has_address);
        let has_room = config.max_streams_per_connection >= MIN_STREAMS;
        if uses_relays && !has_room {
            tracing::warn!(
                "this node uses no relay: that needs --max-streams-per-connection of \
                 {MIN_STREAMS} or more"
            );
        }
        let configured = config.peers.iter().map(|peer| peer.peer_id).collect();
        let mut guest = if has_room {
            Self {
                reachability,
                reservations: Reservations::new(client.relays, configured),
                circuits,
            }
        } else {
            Self {
                reachability,
                reservations: Reservations::new(0, HashSet::new()),
                circuits: CircuitDials::new([]),
            }
        };
        guest.reservations.reachable(guest.reachability.reachable());
        guest
    }

    /// The node listens on `address` now.
    pub(super) fn listens(&mut self, address: &Multiaddr) {
        self.reachability.add(address);
        self.reservations.reachable(self.reachability.reachable());
    }

    /// The node listens on `address` no more.
    pub(super) fn stops_listening(&mut self, address: &Multiaddr) {
        self.reachability.remove(address);
        self.reservations.reachable(self.reachability.reachable());
    }

    /// A connection to `peer` is open at `point`.
    pub(super) fn opened(
        &mut self,
        connection: ConnectionId,
        peer: PeerId,
        point: &ConnectedPoint,
    ) {
        self.reservations.opened(connection, peer, point);
    }

    /// `listener` ended; `refused` when a relay did not grant the reservation. Listeners of
    /// this node itself are ignored.
    pub(super) fn listener_closed(&mut self, listener: ListenerId, refused: bool) {
        self.reservations
            .listener_closed(listener, refused, Instant::now());
    }
}

impl Node {
    /// The peer of `connection` says that it speaks `protocols`. One that proved itself as a
    /// node and is a relay can be asked from now on.
    pub(super) fn peer_speaks(&mut self, connection: ConnectionId, protocols: &[StreamProtocol]) {
        let is_node = self.class_of(connection) == Some(ConnectionClass::Node);
        if is_node && protocols.contains(&HOP_PROTOCOL_NAME) {
            self.guest.reservations.offers_relay(connection);
            self.ask_a_relay();
        }
    }

    /// Asks one more relay for a reservation, when one is wanted and one can be asked.
    pub(super) fn ask_a_relay(&mut self) {
        let bulk = &self.swarm.behaviour().inner().bulk;
        let ask = self.guest.reservations.ask(Instant::now(), |connection| {
            bulk.take_for_relay(connection, PLACES_OF_A_RESERVATION)
        });
        let Some(ask) = ask else {
            return;
        };
        match self.swarm.listen_on(ask.address) {
            Ok(listener) => self.guest.reservations.listening(ask.connection, listener),
            Err(err) => {
                tracing::debug!(relay = %ask.relay, %err, "reservation not asked for");
                self.guest.reservations.not_started(ask.connection);
            }
        }
    }

    /// Dials the peers of the operator that stand behind a relay and are due, and each relay
    /// on the way that has no connection yet.
    pub(super) fn dial_circuits(&mut self) {
        let gate = self.swarm.behaviour();
        let RelayGuest {
            reservations,
            circuits,
            ..
        } = &mut self.guest;
        let way = |relay| {
            let Some(connection) = reservations.connection_to(relay) else {
                return Way::NotConnected;
            };
            if gate.class_of(connection) != Some(ConnectionClass::Node) {
                return Way::NoPlace;
            }
            gate.inner()
                .bulk
                .take_for_relay(connection, PLACES_OF_A_CIRCUIT)
                .map_or(Way::NoPlace, Way::Place)
        };
        let connected = |peer| self.connected.contains(&peer);
        for dial in circuits.due(Instant::now(), connected, way) {
            self.dial_circuit(dial);
        }
    }

    fn dial_circuit(&mut self, dial: CircuitDial) {
        let dial = match dial {
            CircuitDial::Circuit(dial) => dial,
            CircuitDial::Relay(address) => {
                let Some(relay) = pinned_peer(&address) else {
                    return;
                };
                Dial::new(relay, vec![address])
            }
        };
        let connection = dial.connection();
        if let Err(err) = self.swarm.dial(dial.into_options()) {
            tracing::debug!(%err, "dial for a peer behind a relay not started");
            self.guest.circuits.not_started(connection);
        }
    }

    /// The proof of work of `peer` verified on `connection`. When it runs through a relay, a
    /// hole punch starts if the gate has a place for one more incoming connection of the peer.
    pub(super) fn punch_after_proof(&mut self, peer: PeerId, connection: ConnectionId) {
        let behaviours = self.swarm.behaviour_mut().inner_mut();
        let room = behaviours
            .gate
            .ledger()
            .check_dial_for_peer(Some(&peer), &[]);
        behaviours
            .punch
            .proven(connection, room.is_ok(), Instant::now());
    }

    /// The hole punch with a peer has a result. A direct connection ends the pause of the
    /// peer, also when it proved itself only after its relayed connection was gone.
    pub(super) fn punch_ended(&mut self, ended: PunchEnded) {
        let PunchEnded { peer, direct } = ended;
        tracing::debug!(%peer, direct, "hole punch ended");
        if direct {
            self.guest.circuits.reached(peer);
        }
    }

    /// Whether a direct connection to `peer` is open on which its proof of work verified.
    /// Anybody can hold a connection open for a while without a proof.
    fn is_reached(&self, peer: PeerId) -> bool {
        let is_node = |connection| self.class_of(connection) == Some(ConnectionClass::Node);
        self.connected.connections(&peer).any(is_node)
    }

    /// The dial of `connection` to `peer` failed.
    pub(super) fn guest_dial_failed(&mut self, connection: ConnectionId, peer: Option<PeerId>) {
        let is_direct = peer.is_some_and(|peer| self.is_reached(peer));
        self.guest
            .circuits
            .failed(connection, is_direct, Instant::now());
    }

    /// `connection` to `peer` is gone. Called when the direct connections of the peer are up
    /// to date.
    pub(super) fn guest_connection_ended(&mut self, connection: ConnectionId, peer: PeerId) {
        if let Some(listener) = self.guest.reservations.closed(connection) {
            self.swarm.remove_listener(listener);
        }
        let is_direct = self.is_reached(peer);
        self.guest
            .circuits
            .ended(connection, is_direct, Instant::now());
    }
}

#[cfg(test)]
mod tests;
