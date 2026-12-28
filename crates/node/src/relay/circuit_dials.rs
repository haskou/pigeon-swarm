// SPDX-License-Identifier: AGPL-3.0-only
//! The dials to a peer that stands behind a relay (networks design section 4.3.5): a `--peer`,
//! or a node that the owner pulls an object from. A connection through a relay lasts seconds
//! and only helps two nodes to agree on a direct one, so such a peer is not dialed again at
//! every tick like the others: one circuit, and then none for ten minutes.
//!
//! A circuit takes a bulk place on the connection to its relay before its stream opens. The
//! relay library opens a circuit only over a connection that is there already, so this node
//! dials the relay first and the circuit later.

use std::time::{Duration, Instant};

use libp2p::{Multiaddr, PeerId, multiaddr::Protocol, swarm::ConnectionId};

use crate::{
    bootstrap::Dial,
    connection_gate::{ConnectionPath, relay_of},
};

/// The bulk places of the connection to the relay that a circuit holds.
pub const PLACES_OF_A_CIRCUIT: usize = 1;

/// For how long a peer is not dialed through its relay after a circuit to it ended.
pub const PAUSE_AFTER_A_CIRCUIT: Duration = Duration::from_mins(10);

/// For how long the place of a circuit whose dial failed stays taken. The dial gives up first:
/// the relay library waits this long for the answer of the relay, on a stream that is open.
pub const WAIT_FOR_AN_ANSWER: Duration = Duration::from_mins(1);

/// Whether `address` leads to its peer through a relay.
#[must_use]
pub fn is_behind_a_relay(address: &Multiaddr) -> bool {
    ConnectionPath::outbound(address) == ConnectionPath::Relayed
}

/// What the node has towards a relay when a circuit through it is due.
pub enum Way<P> {
    /// No direct connection.
    NotConnected,
    /// A connection that takes no circuit now: it has no free bulk place, or the relay has
    /// not proved itself there yet.
    NoPlace,
    /// A connection, and the place that the circuit holds from now on.
    Place(P),
}

/// A dial to start now.
pub enum CircuitDial {
    /// The relay itself, at the address that the operator gave.
    Relay(Multiaddr),
    /// The peer through its relay. The place on the connection to the relay is taken.
    Circuit(Dial),
}

/// What comes of the circuit that a pull asks for.
pub enum ForAPull {
    /// It is dialed now.
    Dial(Box<Dial>),
    /// One to the peer runs already.
    Runs,
    /// None now: the last one led to nothing a while ago, or there is no place for one.
    No,
}

/// The way to one peer through one relay, and the circuit that runs there.
struct Route<P> {
    peer: PeerId,
    relay: PeerId,
    relay_address: Multiaddr,
    address: Multiaddr,
    /// The connection of the circuit and its bulk place, from before the dial to its end.
    circuit: Option<(ConnectionId, P)>,
    /// The place of a circuit whose dial failed, and until when its stream may be open.
    unanswered: Option<(Instant, P)>,
    /// No circuit before this time.
    quiet_until: Option<Instant>,
    /// It is of a pull: one circuit, and it is forgotten after the pause.
    is_of_a_pull: bool,
}

impl<P> Route<P> {
    /// The route of `address`, which names a relay, a circuit part and a peer behind it, in
    /// this order at its end, and no second circuit part.
    fn new(address: &Multiaddr) -> Option<Self> {
        let relay = relay_of(address)?;
        let mut relay_address = address.clone();
        let Some(Protocol::P2p(peer)) = relay_address.pop() else {
            return None;
        };
        if relay_address.pop() != Some(Protocol::P2pCircuit) {
            return None;
        }
        Some(Self {
            peer,
            relay,
            relay_address,
            address: address.clone(),
            circuit: None,
            unanswered: None,
            quiet_until: None,
            is_of_a_pull: false,
        })
    }

    fn is_quiet(&self, now: Instant) -> bool {
        self.quiet_until.is_some_and(|until| now < until)
    }

    /// Whether a circuit runs, its stream may be open, or its pause is not over.
    fn is_in_use(&self, now: Instant) -> bool {
        self.circuit.is_some() || self.unanswered.is_some() || self.is_quiet(now)
    }

    /// The pause is for a circuit that led to nothing.
    fn pause(&mut self, direct: bool, now: Instant) {
        self.quiet_until = (!direct).then(|| now + PAUSE_AFTER_A_CIRCUIT);
    }
}

/// The peers of the operator that stand behind a relay, and those of the last pulls. `P` holds
/// one bulk place.
pub struct CircuitDials<P> {
    routes: Vec<Route<P>>,
}

impl<P> CircuitDials<P> {
    /// The peers among `addresses` that stand behind a relay; the others are ignored.
    #[must_use]
    pub fn new<'a>(addresses: impl IntoIterator<Item = &'a Multiaddr>) -> Self {
        Self {
            routes: addresses.into_iter().filter_map(Route::new).collect(),
        }
    }

    /// How many addresses name a peer behind a relay.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.routes.len()
    }

    /// The dials that are due at `now`. `connected` says whether there is a direct
    /// connection to a peer, and `way` takes a place on the one to a relay. A peer that is
    /// named behind several relays has one circuit at a time, and a route none while the
    /// stream of a failed one may be open.
    pub fn due(
        &mut self,
        now: Instant,
        connected: impl Fn(PeerId) -> bool,
        mut way: impl FnMut(PeerId) -> Way<P>,
    ) -> Vec<CircuitDial> {
        self.forget(now);
        let mut due = Vec::new();
        for at in 0..self.routes.len() {
            let peer = self.routes[at].peer;
            let has_circuit = self
                .routes
                .iter()
                .any(|other| other.peer == peer && other.circuit.is_some());
            let route = &mut self.routes[at];
            if has_circuit || route.is_of_a_pull || route.is_in_use(now) || connected(peer) {
                continue;
            }
            match way(route.relay) {
                Way::NotConnected => due.push(CircuitDial::Relay(route.relay_address.clone())),
                Way::NoPlace => {}
                Way::Place(place) => {
                    let dial = Dial::new(peer, vec![route.address.clone()]);
                    route.circuit = Some((dial.connection(), place));
                    due.push(CircuitDial::Circuit(dial));
                }
            }
        }
        due
    }

    /// The one circuit of a pull to the peer of `address`, whose relay is connected. `way`
    /// takes a place on that connection. The pause of the peer holds for a pull too.
    pub fn for_a_pull(
        &mut self,
        address: &Multiaddr,
        now: Instant,
        way: impl FnOnce(PeerId) -> Way<P>,
    ) -> ForAPull {
        self.forget(now);
        let Some(mut route) = Route::new(address) else {
            return ForAPull::No;
        };
        let to_the_peer = || self.routes.iter().filter(|other| other.peer == route.peer);
        if to_the_peer().any(|other| other.circuit.is_some()) {
            return ForAPull::Runs;
        }
        if to_the_peer().any(|other| other.is_in_use(now)) {
            return ForAPull::No;
        }
        let Way::Place(place) = way(route.relay) else {
            return ForAPull::No;
        };
        let dial = Dial::new(route.peer, vec![address.clone()]);
        route.circuit = Some((dial.connection(), place));
        route.is_of_a_pull = true;
        self.routes.push(route);
        ForAPull::Dial(Box::new(dial))
    }

    /// Gives back the places whose stream is gone by `now`, and forgets the peers of the pulls
    /// that ended long ago.
    fn forget(&mut self, now: Instant) {
        for route in &mut self.routes {
            route.unanswered.take_if(|(until, _)| *until <= now);
        }
        self.routes
            .retain(|route| !route.is_of_a_pull || route.is_in_use(now));
    }

    /// The swarm did not start the dial of `connection`: nobody was asked, so no pause.
    pub fn not_started(&mut self, connection: ConnectionId) {
        if let Some(route) = self.route_of(connection) {
            route.circuit = None;
        }
    }

    /// The dial of `connection` failed at `now`. Like [`CircuitDials::ended`], and its place
    /// stays taken for [`WAIT_FOR_AN_ANSWER`]. Returns the peer of the circuit, when it was one.
    pub fn failed(
        &mut self,
        connection: ConnectionId,
        direct: bool,
        now: Instant,
    ) -> Option<PeerId> {
        let route = self.route_of(connection)?;
        let place = route.circuit.take().map(|(_, place)| place);
        route.unanswered = place.map(|place| (now + WAIT_FOR_AN_ANSWER, place));
        route.pause(direct, now);
        Some(route.peer)
    }

    /// The circuit of `connection` ended at `now`. `direct` says whether there is a direct
    /// connection to its peer. Other connections are ignored.
    pub fn ended(&mut self, connection: ConnectionId, direct: bool, now: Instant) {
        if let Some(route) = self.route_of(connection) {
            route.circuit = None;
            route.pause(direct, now);
        }
    }

    /// There is a direct connection to `peer` that proved itself, so no pause keeps this node
    /// from dialing it again when that one ends.
    pub fn reached(&mut self, peer: PeerId) {
        for route in self.routes.iter_mut().filter(|route| route.peer == peer) {
            route.quiet_until = None;
        }
    }

    fn route_of(&mut self, connection: ConnectionId) -> Option<&mut Route<P>> {
        self.routes.iter_mut().find(|route| {
            route
                .circuit
                .as_ref()
                .is_some_and(|(open, _)| *open == connection)
        })
    }
}

#[cfg(test)]
mod route_tests;
#[cfg(test)]
mod tests;
