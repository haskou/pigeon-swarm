// SPDX-License-Identifier: AGPL-3.0-only
//! What the public swarm needs to run the relay, and the addresses at which the relay
//! answers. A relay with no address that others can reach stays off, and the node says so
//! once.

use std::{
    collections::HashMap,
    sync::{Arc, atomic::AtomicU64},
};

use libp2p::{Multiaddr, relay, swarm::ConnectionId};
use pigeon_net::dial_filter::{DialPolicy, check_dial};
use tokio::sync::mpsc::UnboundedSender;

use super::{
    admission::{GivenReservations, RelayAdmission},
    limits::RelayLimits,
};
use crate::connection_gate::PrefixLengths;

/// The relay of one swarm, before the swarm is built.
#[derive(Clone, Debug)]
pub struct RelayServer {
    /// What a place costs and how many there are.
    pub limits: RelayLimits,
    /// How an address is cut to the source that a limit counts.
    pub prefixes: PrefixLengths,
    /// Grows by every byte that the relay passes on, in both directions.
    pub relayed_bytes: Arc<AtomicU64>,
    /// Gets each connection to close, because its guest has its place on a newer one.
    pub replaced: UnboundedSender<ConnectionId>,
    /// Shows which connections hold a reservation.
    pub reserved: GivenReservations,
}

impl RelayServer {
    /// What the relay library runs with: these limits, and an admission with all places free.
    ///
    /// # Errors
    /// [`relay::InvalidLimits`] when the library cannot keep a limit.
    pub fn into_config(self) -> Result<relay::Config, relay::InvalidLimits> {
        let admission =
            RelayAdmission::new(self.limits, self.prefixes, self.replaced).showing(self.reserved);
        relay::Config::new(self.limits.of_a_place(), admission, self.relayed_bytes)
    }
}

/// The addresses at which a relay answers: those that its operator named, or else the
/// listen addresses that others can reach.
#[derive(Debug)]
pub struct RelayAddresses {
    policy: DialPolicy,
    /// Whether the operator named the addresses of the node.
    named: bool,
    /// Each address at which the node listens, and whether the relay answers there.
    listening: HashMap<Multiaddr, bool>,
    said: bool,
}

impl RelayAddresses {
    /// No address yet. `policy` says which addresses others can reach. A relay with `named`
    /// addresses, those that its operator gave, answers at them and at no other.
    #[must_use]
    pub fn new(policy: DialPolicy, named: &[Multiaddr]) -> Self {
        Self {
            policy,
            named: !named.is_empty(),
            listening: HashMap::new(),
            said: false,
        }
    }

    /// The node listens on `address` now. Returns whether the relay answers there.
    pub fn add(&mut self, address: &Multiaddr) -> bool {
        let answers = !self.named && check_dial(address, self.policy).is_ok();
        self.listening.insert(address.clone(), answers);
        answers
    }

    /// The node listens on `address` no more. Returns whether the relay answered there.
    pub fn remove(&mut self, address: &Multiaddr) -> bool {
        self.listening.remove(address).unwrap_or(false)
    }

    /// Whether to say now that the relay stays off: the node listens, others can reach none
    /// of its addresses, and it was not said before.
    pub fn stays_off_unsaid(&mut self) -> bool {
        let stays_off = !self.named
            && !self.listening.is_empty()
            && !self.listening.values().any(|&answers| answers);
        let unsaid = stays_off && !self.said;
        self.said |= stays_off;
        unsaid
    }
}

#[cfg(test)]
mod tests;
