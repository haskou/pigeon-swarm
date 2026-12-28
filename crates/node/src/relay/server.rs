// SPDX-License-Identifier: AGPL-3.0-only
//! What the public swarm needs to run the relay, and the addresses at which the relay
//! answers. A relay with no address that others can reach stays off, and the node says so
//! once.

use std::{
    collections::HashMap,
    sync::{Arc, atomic::AtomicU64},
};

use libp2p::{Multiaddr, relay};
use pigeon_net::dial_filter::{DialPolicy, check_dial};

use super::{admission::RelayAdmission, limits::RelayLimits};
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
}

impl RelayServer {
    /// What the relay library runs with: these limits, and an admission with all places free.
    ///
    /// # Errors
    /// [`relay::InvalidLimits`] when the library cannot keep a limit.
    pub fn into_config(self) -> Result<relay::Config, relay::InvalidLimits> {
        let admission = RelayAdmission::new(self.limits, self.prefixes);
        relay::Config::new(self.limits.of_a_place(), admission, self.relayed_bytes)
    }
}

/// The addresses at which a relay answers: the listen addresses that others can reach.
#[derive(Debug)]
pub struct RelayAddresses {
    policy: DialPolicy,
    /// Each address at which the node listens, and whether others can reach it.
    listening: HashMap<Multiaddr, bool>,
    said: bool,
}

impl RelayAddresses {
    /// No address yet. `policy` says which addresses others can reach.
    #[must_use]
    pub fn new(policy: DialPolicy) -> Self {
        Self {
            policy,
            listening: HashMap::new(),
            said: false,
        }
    }

    /// The node listens on `address` now. Returns whether the relay answers there.
    pub fn add(&mut self, address: &Multiaddr) -> bool {
        let answers = check_dial(address, self.policy).is_ok();
        self.listening.insert(address.clone(), answers);
        answers
    }

    /// The node listens on `address` no more.
    pub fn remove(&mut self, address: &Multiaddr) {
        self.listening.remove(address);
    }

    /// Whether to say now that the relay stays off: the node listens, others can reach none
    /// of its addresses, and it was not said before.
    pub fn stays_off_unsaid(&mut self) -> bool {
        let stays_off =
            !self.listening.is_empty() && !self.listening.values().any(|&answers| answers);
        let unsaid = stays_off && !self.said;
        self.said |= stays_off;
        unsaid
    }
}

#[cfg(test)]
mod tests;
