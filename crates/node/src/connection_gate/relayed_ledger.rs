// SPDX-License-Identifier: AGPL-3.0-only
//! The counting of connections through a circuit relay (networks design section 4.3.5). The
//! address of such a connection is the one of the relay, so it takes no share of a source
//! prefix and no handshake slot: it has caps of its own, for each relay and in all.
//!
//! An incoming one is taken only from a relay at which this node holds a reservation. A
//! relay can be hostile, so what it may bring in a minute is limited too, and losing the
//! reservation does not fill that allowance again. No network types beyond identifiers.

use std::{
    collections::{HashMap, hash_map::Entry},
    time::Instant,
};

use libp2p::{Multiaddr, PeerId, swarm::ConnectionId};

use super::{Refusal, below, relayed::relay_of};
use crate::registry::rate::{RegisterLimiter, RegisterRate};

/// Connections through one relay in each direction, as many as a relay opens to one target.
const MOST_PER_RELAY: u32 = 2;
/// Incoming connections through relays: two through each of the three relays at which a node
/// has a place.
const MOST_INCOMING: u32 = 6;
/// Connections that this node opens through relays: places of their own, so that strangers
/// who come in cannot use up the way out.
const MOST_OUTGOING: u32 = 4;
/// Connections that one relay may bring one after the other after a rest. Each costs this
/// node a security handshake.
const BURST_OF_A_RELAY: u32 = 8;
/// Connections that one relay may bring in an hour: 12 a minute.
const PER_HOUR_OF_A_RELAY: u32 = 720;

/// Which end opened a relayed connection.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Direction {
    Incoming,
    Outgoing,
}

/// One relayed connection, with its peer once the handshake named it.
struct Relayed {
    relay: PeerId,
    direction: Direction,
    peer: Option<PeerId>,
}

/// The relayed connections of the node, from the first message about each to its end.
#[derive(Default)]
pub struct RelayedLedger {
    /// How many reservations this node holds at each relay. One that moves to a new
    /// connection counts twice until the old connection is gone.
    reserved: HashMap<PeerId, u32>,
    open: HashMap<ConnectionId, Relayed>,
    /// The bucket of each relay that brought a connection lately. One that is full again, 40
    /// seconds after a burst at the latest, is dropped when the next connection comes.
    rates: HashMap<PeerId, RegisterLimiter>,
}

impl RelayedLedger {
    /// This node holds a reservation at `relay` now.
    pub fn reserved_at(&mut self, relay: PeerId) {
        let held = self.reserved.entry(relay).or_default();
        *held = held.saturating_add(1);
    }

    /// One reservation at `relay` is gone. The connections that came through it stay.
    pub fn lost(&mut self, relay: PeerId) {
        if let Entry::Occupied(mut held) = self.reserved.entry(relay) {
            *held.get_mut() -= 1;
            if *held.get() == 0 {
                held.remove();
            }
        }
    }

    /// Admits a connection that comes in at `local`, the address of this node at a relay,
    /// before any handshake.
    ///
    /// # Errors
    /// The [`Refusal`] of the rule that is full; nothing is recorded then.
    pub fn admit_incoming(
        &mut self,
        connection: ConnectionId,
        local: &Multiaddr,
        now: Instant,
    ) -> Result<(), Refusal> {
        let relay = relay_of(local)
            .filter(|relay| self.reserved.contains_key(relay))
            .ok_or(Refusal::UnknownRelay)?;
        self.check_places(relay, Direction::Incoming)?;
        self.spend_rate(relay, now)?;
        self.record(connection, relay, Direction::Incoming);
        Ok(())
    }

    /// Admits a dial of this node to `dialed`, an address behind a relay, before it starts.
    ///
    /// # Errors
    /// The [`Refusal`] of the rule that is full; nothing is recorded then.
    pub fn admit_outgoing(
        &mut self,
        connection: ConnectionId,
        dialed: &Multiaddr,
    ) -> Result<(), Refusal> {
        let relay = relay_of(dialed).ok_or(Refusal::UnknownRelay)?;
        self.check_places(relay, Direction::Outgoing)?;
        self.record(connection, relay, Direction::Outgoing);
        Ok(())
    }

    /// Admits a connection that finished its handshake with `peer`, in either direction. On
    /// a refusal the connection is forgotten.
    ///
    /// # Errors
    /// [`Refusal::RelayedPerPeer`] when `peer` has a relayed connection already, or
    /// [`Refusal::NotPending`].
    pub fn admit_established(
        &mut self,
        connection: ConnectionId,
        peer: PeerId,
    ) -> Result<(), Refusal> {
        let has_one = self.open.values().any(|held| held.peer == Some(peer));
        if has_one {
            self.forget(connection);
            return Err(Refusal::RelayedPerPeer);
        }
        let held = self.open.get_mut(&connection).ok_or(Refusal::NotPending)?;
        held.peer = Some(peer);
        Ok(())
    }

    /// Forgets `connection`: it closed, failed or was refused by another rule. Safe to call
    /// for any connection and more than once.
    pub fn forget(&mut self, connection: ConnectionId) {
        self.open.remove(&connection);
    }

    /// How many relayed connections are open or being set up.
    #[must_use]
    pub fn held(&self) -> usize {
        self.open.len()
    }

    /// Whether one more connection through `relay` fits.
    fn check_places(&self, relay: PeerId, direction: Direction) -> Result<(), Refusal> {
        let held = self
            .open
            .values()
            .filter(|held| held.direction == direction);
        let through_relay = held.clone().filter(|held| held.relay == relay).count();
        if !below(through_relay, MOST_PER_RELAY) {
            return Err(Refusal::PerRelay);
        }
        let (most, refusal) = match direction {
            Direction::Incoming => (MOST_INCOMING, Refusal::RelayedIncoming),
            Direction::Outgoing => (MOST_OUTGOING, Refusal::RelayedOutgoing),
        };
        if below(held.count(), most) {
            Ok(())
        } else {
            Err(refusal)
        }
    }

    /// Takes one connection from what `relay` may bring now. Only a relay with a reservation
    /// gets here, so the table is as small as their number.
    fn spend_rate(&mut self, relay: PeerId, now: Instant) -> Result<(), Refusal> {
        let rate = RegisterRate::new(BURST_OF_A_RELAY, PER_HOUR_OF_A_RELAY)
            .map_err(|_| Refusal::RelayRate)?;
        self.rates.retain(|_, bucket| {
            bucket.sweep(now);
            bucket.tracked_prefixes() > 0
        });
        let bucket = self
            .rates
            .entry(relay)
            .or_insert_with(|| RegisterLimiter::new(rate, 1));
        if bucket.admit(None, now) {
            Ok(())
        } else {
            Err(Refusal::RelayRate)
        }
    }

    fn record(&mut self, connection: ConnectionId, relay: PeerId, direction: Direction) {
        let relayed = Relayed {
            relay,
            direction,
            peer: None,
        };
        self.open.insert(connection, relayed);
    }
}

#[cfg(test)]
mod move_tests;
#[cfg(test)]
mod rate_tests;
#[cfg(test)]
mod tests;
