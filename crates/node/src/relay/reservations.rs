// SPDX-License-Identifier: AGPL-3.0-only
//! Which relays a node that nobody can reach asks for a reservation (networks design section
//! 4.3.5). No sockets and no clock of its own: the swarm loop tells it what happened, and
//! asks it at each tick, and when a peer says what it speaks, whether to ask one more.
//!
//! A relay is asked only on a connection that this node dialed, so nobody gets picked by
//! connecting. The relay library asks on the first direct connection to a peer, so that one
//! has to be the dialed one. Relays stand in different address groups.
//!
//! A reservation holds two bulk places of its connection from before the first stream to
//! its end, whichever way it ends.

use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

use libp2p::{
    Multiaddr, PeerId,
    core::{ConnectedPoint, transport::ListenerId},
    multiaddr::Protocol,
    swarm::ConnectionId,
};

use crate::{
    connection_gate::{ConnectionPath, OpenedBy, SourcePrefix},
    peer_cache::GROUP_LENGTHS,
};

/// The bulk places of its connection that a reservation holds.
pub const PLACES_OF_A_RESERVATION: usize = 2;

/// For how long a relay that refused is not asked again. A relay whose reservation ended
/// while the connection stayed open has the same pause on that connection. A relay that
/// refuses and closes the connection at once may be asked on the next one, like a relay that
/// closes without an answer: this node opens that one, at its redial interval.
pub const PAUSE_AFTER_A_REFUSAL: Duration = Duration::from_mins(5);

/// One request for a reservation, to start now. Its places are taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    /// The relay.
    pub relay: PeerId,
    /// The connection to it that this node dialed.
    pub connection: ConnectionId,
    /// The address to listen on: the one dialed, the relay and the circuit part.
    pub address: Multiaddr,
}

/// Where a relay is asked that this node dialed at an IP address.
struct Dialed {
    group: SourcePrefix,
    at_the_relay: Multiaddr,
}

impl Dialed {
    fn new(address: &Multiaddr, relay: PeerId) -> Option<Self> {
        let group = GROUP_LENGTHS.of_multiaddr(address)?;
        let relay_address = address.clone().with_p2p(relay).ok()?;
        Some(Self {
            group,
            at_the_relay: relay_address.with(Protocol::P2pCircuit),
        })
    }
}

/// One direct connection. `P` holds the bulk places of its reservation.
struct Direct<P> {
    id: ConnectionId,
    peer: PeerId,
    /// `None` for a connection on which no relay is ever asked.
    dialed: Option<Dialed>,
    is_relay: bool,
    /// The places of the reservation that is held or asked for here.
    places: Option<P>,
    /// Nothing is asked here before this time.
    quiet_until: Option<Instant>,
}

/// The connections that a relay could be asked on, and the reservations of the node. `P` is
/// what holds the bulk places of one reservation.
pub struct Reservations<P> {
    wanted: usize,
    configured: HashSet<PeerId>,
    reachable: bool,
    /// The direct connections, the oldest first.
    open: Vec<Direct<P>>,
    /// The connection and the relay of each listener that has not ended, also when the
    /// connection ended before it.
    listeners: HashMap<ListenerId, (ConnectionId, PeerId)>,
    /// Until when each relay that refused is not asked.
    refused: HashMap<PeerId, Instant>,
}

impl<P> Reservations<P> {
    /// No connection yet. The node wants `wanted` reservations, and asks the peers of its
    /// operator, `configured`, first.
    #[must_use]
    pub fn new(wanted: usize, configured: HashSet<PeerId>) -> Self {
        Self {
            wanted,
            configured,
            reachable: false,
            open: Vec::new(),
            listeners: HashMap::new(),
            refused: HashMap::new(),
        }
    }

    /// A connection to `peer` is open at `point`. One through a relay is ignored: nobody is
    /// asked over it.
    pub fn opened(&mut self, connection: ConnectionId, peer: PeerId, point: &ConnectedPoint) {
        if ConnectionPath::at(point) == ConnectionPath::Relayed {
            return;
        }
        let dialed = match OpenedBy::of(point) {
            OpenedBy::ThisNode { address } => Dialed::new(address, peer),
            OpenedBy::Peer { .. } => None,
        };
        self.open.push(Direct {
            id: connection,
            peer,
            dialed,
            is_relay: false,
            places: None,
            quiet_until: None,
        });
    }

    /// The peer of `connection` proved itself as a node and says that it is a relay.
    pub fn offers_relay(&mut self, connection: ConnectionId) {
        if let Some(direct) = self.direct_mut(connection) {
            direct.is_relay = true;
        }
    }

    /// `connection` is gone, and any reservation on it. Returns the listener of that
    /// reservation if it still runs, which is to be removed: the relay library would ask on
    /// another connection for it, where no places are taken.
    pub fn closed(&mut self, connection: ConnectionId) -> Option<ListenerId> {
        self.open.retain(|direct| direct.id != connection);
        self.listeners
            .iter()
            .find(|(_, (on, _))| *on == connection)
            .map(|(listener, _)| *listener)
    }

    /// Others can reach this node, or not. While they can, it asks no further relay; a
    /// reservation that it holds stays until it is lost.
    pub const fn reachable(&mut self, reachable: bool) {
        self.reachable = reachable;
    }

    /// The connection on which the relay library opens its streams to `relay`: the first
    /// direct one, whoever opened it.
    #[must_use]
    pub fn connection_to(&self, relay: PeerId) -> Option<ConnectionId> {
        self.open
            .iter()
            .find(|direct| direct.peer == relay)
            .map(|direct| direct.id)
    }

    /// The next relay to ask at `now`, if one is wanted. `take_places` takes the bulk places
    /// on a connection, or takes none; a relay without them is passed over and can be asked
    /// at the next call.
    pub fn ask(
        &mut self,
        now: Instant,
        mut take_places: impl FnMut(ConnectionId) -> Option<P>,
    ) -> Option<Ask> {
        if self.reachable || self.held() >= self.wanted {
            return None;
        }
        let mut candidates: Vec<ConnectionId> = self
            .open
            .iter()
            .filter(|direct| self.may_ask(direct, now))
            .map(|direct| direct.id)
            .collect();
        // Stable, so within both parts the oldest connection stays first.
        candidates.sort_by_key(|connection| !self.is_configured(*connection));
        let (connection, places) = candidates
            .into_iter()
            .find_map(|connection| Some((connection, take_places(connection)?)))?;
        let direct = self.direct_mut(connection)?;
        let address = direct.dialed.as_ref()?.at_the_relay.clone();
        direct.places = Some(places);
        Some(Ask {
            relay: direct.peer,
            connection,
            address,
        })
    }

    /// The request on `connection` runs as `listener`.
    pub fn listening(&mut self, connection: ConnectionId, listener: ListenerId) {
        if let Some(direct) = self.direct_mut(connection) {
            let relay = direct.peer;
            self.listeners.insert(listener, (connection, relay));
        }
    }

    /// The swarm did not start the request on `connection`. No relay refused anything.
    pub fn not_started(&mut self, connection: ConnectionId) {
        if let Some(direct) = self.direct_mut(connection) {
            direct.places = None;
        }
    }

    /// The connection of the reservation that runs as `listener`; `None` for any other
    /// listener.
    #[must_use]
    pub fn connection_of(&self, listener: ListenerId) -> Option<ConnectionId> {
        self.listeners
            .get(&listener)
            .map(|(connection, _)| *connection)
    }

    /// `listener` ended at `now`: the relay refused (`refused`), or the reservation is lost.
    /// A listener that is none of these is ignored.
    pub fn listener_closed(&mut self, listener: ListenerId, refused: bool, now: Instant) {
        let Some((connection, relay)) = self.listeners.remove(&listener) else {
            return;
        };
        let until = now + PAUSE_AFTER_A_REFUSAL;
        if refused {
            self.refused.retain(|_, until| *until > now);
            self.refused.insert(relay, until);
        }
        if let Some(direct) = self.direct_mut(connection) {
            direct.places = None;
            direct.quiet_until = Some(until);
        }
    }

    /// How many reservations are held or asked for.
    #[must_use]
    pub fn held(&self) -> usize {
        self.open
            .iter()
            .filter(|direct| direct.places.is_some())
            .count()
    }

    fn direct_mut(&mut self, connection: ConnectionId) -> Option<&mut Direct<P>> {
        self.open.iter_mut().find(|direct| direct.id == connection)
    }

    fn is_configured(&self, connection: ConnectionId) -> bool {
        self.open
            .iter()
            .any(|direct| direct.id == connection && self.configured.contains(&direct.peer))
    }

    /// Whether the peer of `direct` is a relay that can be asked there at `now`, bulk places
    /// aside. A connection with a reservation has its own group taken.
    fn may_ask(&self, direct: &Direct<P>, now: Instant) -> bool {
        let Some(dialed) = &direct.dialed else {
            return false;
        };
        let is_over = |until: &Instant| *until <= now;
        direct.is_relay
            && self.connection_to(direct.peer) == Some(direct.id)
            && direct.quiet_until.as_ref().is_none_or(is_over)
            && self.refused.get(&direct.peer).is_none_or(is_over)
            && !self.is_taken(dialed.group)
    }

    /// Whether a relay in `group` is held or asked.
    fn is_taken(&self, group: SourcePrefix) -> bool {
        self.open
            .iter()
            .filter(|direct| direct.places.is_some())
            .filter_map(|direct| direct.dialed.as_ref())
            .any(|dialed| dialed.group == group)
    }
}

#[cfg(test)]
mod pause_tests;
#[cfg(test)]
mod tests;
