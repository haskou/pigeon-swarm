// SPDX-License-Identifier: AGPL-3.0-only
//! What the swarm loop does on a node that others may not reach: it asks relays for a
//! reservation, and it dials the peers of its operator that stand behind a relay (networks
//! design section 4.3.5). The bulk places for both are taken here, before a stream opens. Once
//! the peer of such a connection proved itself, the two try to connect directly. A pull asks
//! for one such round with a node behind a relay, too.
//!
//! A relay with a reservation of this node may bring it paths of others (ADR 0040 section 2.1):
//! the connection of the reservation is a link of the target for as long as that lives.

use std::{collections::HashSet, time::Instant};

use libp2p::{
    Multiaddr, PeerId,
    core::{ConnectedPoint, transport::ListenerId},
    relay::HOP_PROTOCOL_NAME,
    swarm::{ConnectionId, StreamProtocol},
};
use pigeon_net::bulk::RelayPlaces;

use super::{Node, NodeSwarm};
use crate::{
    bootstrap::Dial,
    config::{Config, RelayClient},
    node_proof::ConnectionClass,
    objects::{LinkWork, Meeting},
    peer_cache::pinned_peer,
    punch::PunchEnded,
    relay::{
        circuit_dials::{
            CircuitDial, CircuitDials, ForAPull, PLACES_OF_A_CIRCUIT, Way, is_behind_a_relay,
        },
        limits::MIN_STREAMS,
        reachability::Reachability,
        reservations::{PLACES_OF_A_RESERVATION, Reservations},
    },
};

/// What this node knows and holds as one that others may not reach.
pub(super) struct RelayGuest {
    reachability: Reachability,
    reservations: Reservations<RelayPlaces>,
    circuits: CircuitDials<RelayPlaces>,
    /// Whether a connection has the bulk places for a relay.
    has_room: bool,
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
                has_room,
            }
        } else {
            Self {
                reachability,
                reservations: Reservations::new(0, HashSet::new()),
                circuits: CircuitDials::new([]),
                has_room,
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

    /// The connection of the reservation that runs as `listener`.
    pub(super) fn connection_of(&self, listener: ListenerId) -> Option<ConnectionId> {
        self.reservations.connection_of(listener)
    }

    /// `listener` ended; `refused` when a relay did not grant the reservation. Listeners of
    /// this node itself are ignored.
    pub(super) fn listener_closed(&mut self, listener: ListenerId, refused: bool) {
        self.reservations
            .listener_closed(listener, refused, Instant::now());
    }
}

/// What this node has towards `relay` for a circuit now, with its place taken.
fn way_through(
    swarm: &NodeSwarm,
    reservations: &Reservations<RelayPlaces>,
    relay: PeerId,
) -> Way<RelayPlaces> {
    let Some(connection) = reservations.connection_to(relay) else {
        return Way::NotConnected;
    };
    let gate = swarm.behaviour();
    if gate.class_of(connection) != Some(ConnectionClass::Node) {
        return Way::NoPlace;
    }
    gate.inner()
        .bulk
        .take_for_relay(connection, PLACES_OF_A_CIRCUIT)
        .map_or(Way::NoPlace, Way::Place)
}

impl Node {
    /// `listener` has an address at a relay: the reservation is there, and the relay may bring
    /// paths on its connection.
    pub(super) fn reserved(&mut self, listener: ListenerId) {
        if let Some(connection) = self.guest.connection_of(listener) {
            self.target.link_opened(connection);
        }
    }

    /// `listener` ended, and with it the link of its reservation. Listeners of this node
    /// itself have none.
    pub(super) fn guest_listener_closed(&mut self, listener: ListenerId, refused: bool) {
        if let Some(connection) = self.guest.connection_of(listener) {
            self.target.link_closed(connection);
        }
        self.guest.listener_closed(listener, refused);
    }

    /// Does what a pull needs of the swarm.
    pub(super) fn work_for_a_pull(&mut self, work: LinkWork) {
        match work {
            LinkWork::Meet(meeting) => self.meet(&meeting),
            work => self
                .pulls
                .perform(work, &mut self.swarm, |gate| &mut gate.inner_mut().bulk),
        }
    }

    /// Starts the round of hole punching that a pull asks for, or tells it that there is none.
    fn meet(&mut self, meeting: &Meeting) {
        let RelayGuest {
            reservations,
            circuits,
            has_room,
            ..
        } = &mut self.guest;
        let circuit = if *has_room {
            let way = |relay| way_through(&self.swarm, reservations, relay);
            circuits.for_a_pull(&meeting.circuit, Instant::now(), way)
        } else {
            ForAPull::No
        };
        let is_running = match circuit {
            ForAPull::Dial(dial) => self.dial_circuit(CircuitDial::Circuit(*dial)),
            ForAPull::Runs => true,
            ForAPull::No => false,
        };
        if !is_running {
            self.pulls.meeting_ended(meeting.peer);
        }
    }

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
        let RelayGuest {
            reservations,
            circuits,
            ..
        } = &mut self.guest;
        let way = |relay| way_through(&self.swarm, reservations, relay);
        let connected = |peer| self.connected.contains(&peer);
        for dial in circuits.due(Instant::now(), connected, way) {
            self.dial_circuit(dial);
        }
    }

    /// Whether the dial started.
    fn dial_circuit(&mut self, dial: CircuitDial) -> bool {
        let dial = match dial {
            CircuitDial::Circuit(dial) => dial,
            CircuitDial::Relay(address) => {
                let Some(relay) = pinned_peer(&address) else {
                    return false;
                };
                Dial::new(relay, vec![address])
            }
        };
        let connection = dial.connection();
        let started = self.swarm.dial(dial.into_options());
        if let Err(err) = &started {
            tracing::debug!(%err, "dial for a peer behind a relay not started");
            self.guest.circuits.not_started(connection);
        }
        started.is_ok()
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
        self.pulls.meeting_ended(peer);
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
        let circuits = &mut self.guest.circuits;
        if let Some(peer) = circuits.failed(connection, is_direct, Instant::now()) {
            self.pulls.meeting_ended(peer);
        }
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
