// SPDX-License-Identifier: AGPL-3.0-only
//! What the swarm loop does for the circuit relay: it offers the listen addresses that
//! others can reach, which is what turns the relay on, and says once when there is none.

use std::sync::{Arc, atomic::AtomicU64};

use libp2p::Multiaddr;

use super::Node;

impl Node {
    /// The bytes that this node passed on as a relay, since it started.
    #[must_use]
    pub fn relayed_bytes(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.relayed_bytes)
    }

    /// The node listens on `address` now.
    pub(super) fn relay_listens(&mut self, address: &Multiaddr) {
        if self.relay.as_mut().is_some_and(|relay| relay.add(address)) {
            self.swarm.add_external_address(address.clone());
        }
    }

    /// The node listens on `address` no more.
    pub(super) fn relay_stops_listening(&mut self, address: &Multiaddr) {
        if let Some(relay) = &mut self.relay {
            relay.remove(address);
            self.swarm.remove_external_address(address);
        }
    }

    /// Warns when the relay stays off, once.
    pub(super) fn say_if_the_relay_stays_off(&mut self) {
        if self
            .relay
            .as_mut()
            .is_some_and(super::RelayAddresses::stays_off_unsaid)
        {
            tracing::warn!(
                "the relay stays off: others can reach none of the addresses this node listens on"
            );
        }
    }
}

#[cfg(test)]
mod tests;
