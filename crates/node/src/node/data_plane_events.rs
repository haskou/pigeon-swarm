// SPDX-License-Identifier: AGPL-3.0-only
//! What the swarm loop does for the data plane of the public network: it hands over the events
//! of the bulk streams with the class of their connection, and does the work that the paths and
//! the pulls ask for.

use pigeon_net::bulk::BulkEvent;

use super::Node;
use crate::{
    data_plane::PlaneWork, forwarding::ForwardingCounts, node_proof::NodeProofGate,
    objects::LinkWork,
};

impl Node {
    /// What this node passed on for others on the public network, since it started.
    #[must_use]
    pub fn forwarding_counts(&self) -> ForwardingCounts {
        self.plane.forwarding_counts()
    }

    /// An event of the bulk streams.
    pub(super) fn on_bulk_event(&mut self, event: BulkEvent) {
        let gate = self.swarm.behaviour();
        self.plane
            .take(event, |connection| gate.class_of(connection));
    }

    /// Does what a path or a pull needs. A round of hole punching runs through the relays of
    /// this node, so the node starts it itself.
    pub(super) fn work_for_the_plane(&mut self, work: PlaneWork) {
        match work {
            PlaneWork::Pull(LinkWork::Meet(meeting)) => self.meet(&meeting),
            work => self
                .plane
                .perform(work, &mut self.swarm, NodeProofGate::class_of, |gate| {
                    &mut gate.inner_mut().bulk
                }),
        }
    }
}

#[cfg(test)]
mod tests;
