// SPDX-License-Identifier: AGPL-3.0-only
//! Who gets a place at the relay (networks design section 4.3.5). The relay asks for
//! each reservation, each renewal and each circuit; the answer is a permit that gives its
//! place back when it is dropped.
//!
//! The rate of the source is checked before a new place is given. A renewal needs no new
//! place and is not counted, so a neighbour at the same address cannot use up the requests
//! that keep a guest its place. A source is its address prefix, at the levels of the
//! connection gate, so new keys at one address share its places. An address without an IP is
//! one shared source.
//!
//! A guest that asks on a new connection keeps its one place, which moves there. The older
//! connection renews nothing any more, and it is named to whoever owns the swarm, which
//! closes it: the guest lost it, or does not use it.
//!
//! What is held is counted anew at each request, from the places whose permits still live.
//! There are at most 64 of a kind, and no count is kept that a missed event could falsify.

use std::{
    fmt,
    sync::{Arc, Mutex, PoisonError, Weak},
    time::Instant,
};

use libp2p::{Multiaddr, PeerId, relay, swarm::ConnectionId};
use tokio::sync::mpsc::UnboundedSender;

use super::limits::RelayLimits;
use crate::{
    connection_gate::{LevelCaps, Places, PrefixLengths, SourceKeys, below, source_fits},
    registry::rate::{RegisterLimiter, TRACKED_PREFIXES},
};

/// One source has at most this part of the places of a kind, and never less than one.
const SOURCE_SHARE: u32 = 8;

/// Circuits to one target. One more would take a stream that the connection to the target
/// has no room for.
const CIRCUITS_PER_TARGET: u32 = 2;

/// Circuits from one source to one target, so that no address holds a whole target. A `/32`
/// may have both circuits of a target.
const CIRCUITS_PER_SOURCE_AND_TARGET: u32 = 1;

/// A reservation that is held.
struct Reservation {
    peer: PeerId,
    connection: ConnectionId,
    source: Option<SourceKeys>,
}

/// A circuit that is open or being set up.
struct Circuit {
    caller: PeerId,
    source: Option<SourceKeys>,
    target: PeerId,
}

/// The places that one source, or one peer, may have of `most`.
fn share_of(most: u32) -> u32 {
    (most / SOURCE_SHARE).max(1)
}

/// The caps of one source: an eighth of `most` places, and four times that for a `/32`.
fn caps_of_a_source(most: u32) -> LevelCaps {
    LevelCaps::from_share(share_of(most).into(), Some(most.into()))
}

/// A reservation, the connection that holds it and the peer at the other end.
type Reserved = (ConnectionId, PeerId, Weak<Reservation>);

/// Which connections hold a live reservation of this relay, for the forwarding between members (ADR
/// 0040 section 2.1). Each copy shows the same reservations.
#[derive(Clone, Default)]
pub struct GivenReservations(Arc<Mutex<Vec<Reserved>>>);

impl GivenReservations {
    /// The connections with a live reservation, the oldest first, each with its peer.
    #[must_use]
    pub fn live(&self) -> Vec<(ConnectionId, PeerId)> {
        let reserved = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let live = reserved
            .iter()
            .filter(|(_, _, place)| place.strong_count() > 0);
        live.map(|(connection, peer, _)| (*connection, *peer))
            .collect()
    }

    /// Adds the reservation `place` that `peer` holds on `connection`, unless it is a
    /// renewal of one that is here. A peer has one reservation, so the one that it moved
    /// away from is not shown any more, even while its connection still closes.
    fn add(&self, connection: ConnectionId, peer: PeerId, place: &Arc<Reservation>) {
        let mut reserved = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        reserved.retain(|(held, of, place)| {
            place.strong_count() > 0 && (*of != peer || *held == connection)
        });
        if reserved.iter().all(|(held, _, _)| *held != connection) {
            reserved.push((connection, peer, Arc::downgrade(place)));
        }
    }
}

#[cfg(test)]
impl GivenReservations {
    /// How many copies show these reservations.
    pub(crate) fn holders(&self) -> usize {
        Arc::strong_count(&self.0)
    }
}

/// How many there are, and no peer.
impl fmt::Debug for GivenReservations {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("GivenReservations")
            .field(&self.live().len())
            .finish()
    }
}

/// Gives out the places of the relay.
pub struct RelayAdmission {
    prefixes: PrefixLengths,
    reservations: Places<Reservation>,
    circuits: Places<Circuit>,
    reservation_requests: RegisterLimiter,
    circuit_requests: RegisterLimiter,
    replaced: UnboundedSender<ConnectionId>,
    reserved: GivenReservations,
}

impl RelayAdmission {
    /// All places are free. `prefixes` cuts an address to its source, and `replaced` gets
    /// each connection whose guest has its place on a newer one.
    #[must_use]
    pub fn new(
        limits: RelayLimits,
        prefixes: PrefixLengths,
        replaced: UnboundedSender<ConnectionId>,
    ) -> Self {
        let settings = limits.settings();
        Self {
            prefixes,
            reservations: Places::new(settings.max_reservations),
            circuits: Places::new(settings.max_circuits),
            reservation_requests: RegisterLimiter::new(limits.reservation_rate(), TRACKED_PREFIXES),
            circuit_requests: RegisterLimiter::new(limits.circuit_rate(), TRACKED_PREFIXES),
            replaced,
            reserved: GivenReservations::default(),
        }
    }

    /// The same admission, which shows its reservations in `reserved` too.
    #[must_use]
    pub fn showing(mut self, reserved: GivenReservations) -> Self {
        self.reserved = reserved;
        self
    }

    /// Whether `peer`, on `connection` from `address`, gets a reservation at `now`, or keeps
    /// the one it holds there (`renewal`). A renewal takes no second place, and neither does
    /// a peer that asks on another connection: its place moves, if the source of the new
    /// connection has room for it, and stays where it is otherwise.
    pub fn reserve(
        &mut self,
        peer: PeerId,
        connection: ConnectionId,
        address: &Multiaddr,
        renewal: bool,
        now: Instant,
    ) -> Option<relay::Permit> {
        self.place(peer, connection, address, renewal, now)
            .map(relay::Permit::new)
    }

    fn place(
        &mut self,
        peer: PeerId,
        connection: ConnectionId,
        address: &Multiaddr,
        renewal: bool,
        now: Instant,
    ) -> Option<Arc<Reservation>> {
        let source = self.prefixes.keys_of_multiaddr(address);
        let held = self.reservations.held();
        let own = held.iter().find(|one| one.peer == peer);
        let own_here = own.filter(|own| own.connection == connection);
        if renewal {
            return own_here.map(Arc::clone);
        }
        if !self.reservation_requests.admit(source, now) || own_here.is_some() {
            return None;
        }
        let others = || held.iter().filter(|one| one.peer != peer);
        let has_room = below(others().count(), self.reservations.most())
            && source_fits(
                others().map(|one| one.source),
                source,
                &caps_of_a_source(self.reservations.most()),
            );
        if !has_room {
            return None;
        }
        if let Some(own) = own {
            self.reservations.forget(|one| one.peer == peer);
            // Nobody listens only while the node stops.
            let _ = self.replaced.send(own.connection);
        }
        Some(self.reservations.give(Reservation {
            peer,
            connection,
            source,
        }))
    }

    /// Whether `caller` at `address` gets a circuit to `target` at `now`.
    pub fn connect(
        &mut self,
        caller: PeerId,
        address: &Multiaddr,
        target: PeerId,
        now: Instant,
    ) -> Option<relay::Permit> {
        let source = self.prefixes.keys_of_multiaddr(address);
        if !self.circuit_requests.admit(source, now) {
            return None;
        }
        let held = self.circuits.held();
        let from_the_caller = held.iter().filter(|one| one.caller == caller).count();
        let to_the_target = || held.iter().filter(|one| one.target == target);
        let has_room = below(held.len(), self.circuits.most())
            && below(from_the_caller, share_of(self.circuits.most()))
            && below(to_the_target().count(), CIRCUITS_PER_TARGET)
            && source_fits(
                held.iter().map(|one| one.source),
                source,
                &caps_of_a_source(self.circuits.most()),
            )
            && source_fits(
                to_the_target().map(|one| one.source),
                source,
                &LevelCaps::within_range(
                    CIRCUITS_PER_SOURCE_AND_TARGET.into(),
                    CIRCUITS_PER_TARGET.into(),
                ),
            );
        has_room.then(|| {
            relay::Permit::new(self.circuits.give(Circuit {
                caller,
                source,
                target,
            }))
        })
    }
}

impl relay::Admission for RelayAdmission {
    fn admit_reservation(
        &mut self,
        peer: PeerId,
        connection: ConnectionId,
        address: &Multiaddr,
        renewal: bool,
    ) -> Option<relay::Permit> {
        let place = self.place(peer, connection, address, renewal, Instant::now())?;
        self.reserved.add(connection, peer, &place);
        Some(relay::Permit::new(place))
    }

    fn admit_circuit(
        &mut self,
        source: PeerId,
        _connection: ConnectionId,
        address: &Multiaddr,
        target: PeerId,
    ) -> Option<relay::Permit> {
        self.connect(source, address, target, Instant::now())
    }
}

#[cfg(test)]
mod tests;
