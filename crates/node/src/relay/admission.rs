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
//! What is held is counted anew at each request, from the places whose permits still live.
//! There are at most 64 of a kind, and no count is kept that a missed event could falsify.

use std::{
    sync::{Arc, Weak},
    time::Instant,
};

use libp2p::{Multiaddr, PeerId, relay, swarm::ConnectionId};

use super::limits::RelayLimits;
use crate::{
    connection_gate::{LevelCaps, PrefixLengths, SourceKeys, SourceLevels, below},
    registry::rate::RegisterLimiter,
};

/// Prefixes that each of the two rate stores remembers.
pub const TRACKED_PREFIXES: usize = 4_096;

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
    source: Option<SourceKeys>,
}

/// A circuit that is open or being set up.
struct Circuit {
    caller: PeerId,
    source: Option<SourceKeys>,
    target: PeerId,
}

/// The places of one kind.
struct Places<P> {
    most: u32,
    given: Vec<Weak<P>>,
}

impl<P: Send + Sync + 'static> Places<P> {
    const fn new(most: u32) -> Self {
        Self {
            most,
            given: Vec::new(),
        }
    }

    /// The places whose permits still live. The others are forgotten.
    fn held(&mut self) -> Vec<Arc<P>> {
        let held: Vec<Arc<P>> = self.given.iter().filter_map(Weak::upgrade).collect();
        self.given = held.iter().map(Arc::downgrade).collect();
        held
    }

    /// Gives out `place`.
    fn give(&mut self, place: P) -> relay::Permit {
        let place = Arc::new(place);
        self.given.push(Arc::downgrade(&place));
        relay::Permit::new(place)
    }

    /// The caps of one source: an eighth of the places, and four times that for a `/32`.
    fn caps_of_a_source(&self) -> LevelCaps {
        LevelCaps::from_share(self.share().into(), Some(self.most.into()))
    }

    /// The places that one source, or one peer, may have.
    fn share(&self) -> u32 {
        (self.most / SOURCE_SHARE).max(1)
    }
}

/// Whether `source` may have one more place beside those that the sources `held` have.
fn source_fits(
    held: impl Iterator<Item = Option<SourceKeys>>,
    source: Option<SourceKeys>,
    caps: &LevelCaps,
) -> bool {
    let mut counts = SourceLevels::default();
    for one in held {
        counts.charge(one, |_, count: &mut u64| *count += 1);
    }
    counts.try_add(source, caps, 1).is_ok()
}

/// Gives out the places of the relay.
pub struct RelayAdmission {
    prefixes: PrefixLengths,
    reservations: Places<Reservation>,
    circuits: Places<Circuit>,
    reservation_requests: RegisterLimiter,
    circuit_requests: RegisterLimiter,
}

impl RelayAdmission {
    /// All places are free. `prefixes` cuts an address to its source.
    #[must_use]
    pub fn new(limits: RelayLimits, prefixes: PrefixLengths) -> Self {
        let settings = limits.settings();
        Self {
            prefixes,
            reservations: Places::new(settings.max_reservations),
            circuits: Places::new(settings.max_circuits),
            reservation_requests: RegisterLimiter::new(limits.reservation_rate(), TRACKED_PREFIXES),
            circuit_requests: RegisterLimiter::new(limits.circuit_rate(), TRACKED_PREFIXES),
        }
    }

    /// Whether `peer` at `address` gets a reservation at `now`, or keeps the one it holds
    /// (`renewal`). A renewal takes no second place.
    pub fn reserve(
        &mut self,
        peer: PeerId,
        address: &Multiaddr,
        renewal: bool,
        now: Instant,
    ) -> Option<relay::Permit> {
        let source = self.prefixes.keys_of_multiaddr(address);
        let held = self.reservations.held();
        let own = held.iter().find(|one| one.peer == peer);
        if renewal && let Some(own) = own {
            return Some(relay::Permit::new(Arc::clone(own)));
        }
        if !self.reservation_requests.admit(source, now) || own.is_some() {
            return None;
        }
        let has_room = below(held.len(), self.reservations.most)
            && source_fits(
                held.iter().map(|one| one.source),
                source,
                &self.reservations.caps_of_a_source(),
            );
        has_room.then(|| self.reservations.give(Reservation { peer, source }))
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
        let has_room = below(held.len(), self.circuits.most)
            && below(from_the_caller, self.circuits.share())
            && below(to_the_target().count(), CIRCUITS_PER_TARGET)
            && source_fits(
                held.iter().map(|one| one.source),
                source,
                &self.circuits.caps_of_a_source(),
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
            self.circuits.give(Circuit {
                caller,
                source,
                target,
            })
        })
    }
}

impl relay::Admission for RelayAdmission {
    fn admit_reservation(
        &mut self,
        peer: PeerId,
        _connection: ConnectionId,
        address: &Multiaddr,
        renewal: bool,
    ) -> Option<relay::Permit> {
        self.reserve(peer, address, renewal, Instant::now())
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
