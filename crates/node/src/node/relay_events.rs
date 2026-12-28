// SPDX-License-Identifier: AGPL-3.0-only
//! What the swarm loop does for the circuit relay: it offers the listen addresses that
//! others can reach, which is what turns the relay on, and says once when there is none.

use std::sync::{Arc, atomic::AtomicU64};

use libp2p::{Multiaddr, swarm::ConnectionId};

use super::Node;

impl Node {
    /// The bytes that went through a relay at this node since it started, as the relay or as
    /// one of the two ends.
    #[must_use]
    pub fn relayed_bytes(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.relayed_bytes)
    }

    /// The node listens on `address` now.
    pub(super) fn relay_listens(&mut self, address: &Multiaddr) {
        self.guest.listens(address);
        if self.relay.as_mut().is_some_and(|relay| relay.add(address)) {
            self.swarm.add_external_address(address.clone());
        }
    }

    /// The node listens on `address` no more.
    pub(super) fn relay_stops_listening(&mut self, address: &Multiaddr) {
        self.guest.stops_listening(address);
        if self
            .relay
            .as_mut()
            .is_some_and(|relay| relay.remove(address))
        {
            self.swarm.remove_external_address(address);
        }
    }

    /// The guest of the relay on `connection` has its place on a newer connection now.
    pub(super) fn guest_moved_from(&mut self, connection: ConnectionId) {
        // It may have closed by itself already.
        let open = self.swarm.close_connection(connection);
        tracing::debug!(%connection, open, "a guest moved to a newer connection");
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
