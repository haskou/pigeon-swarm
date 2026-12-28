// SPDX-License-Identifier: AGPL-3.0-only
//! What the swarm loop does for the forwarding between members (ADR 0040): it hands the
//! streams to the [`Forwarder`](crate::forwarding::Forwarder) and opens the second hops
//! that it asks for.

use pigeon_net::bulk::BulkEvent;

use super::Node;
use crate::forwarding::{ForwardingCounts, SecondHop};

impl Node {
    /// What this node passed on for others on the public network, since it started.
    #[must_use]
    pub fn forwarding_counts(&self) -> ForwardingCounts {
        self.forwarder.counts()
    }

    /// An event of a bulk stream that is no stream of the block protocol.
    pub(super) fn on_forwarding_event(&mut self, event: BulkEvent) {
        let gate = self.swarm.behaviour();
        self.forwarder
            .on_bulk_event(event, |connection| gate.class_of(connection));
    }

    /// Opens the second hop that a path asked for.
    pub(super) fn open_second_hop(&mut self, hop: SecondHop) {
        let class = self.class_of(hop.connection());
        let bulk = &mut self.swarm.behaviour_mut().inner_mut().bulk;
        self.forwarder.open(hop, class, bulk);
    }
}

#[cfg(test)]
mod tests;
