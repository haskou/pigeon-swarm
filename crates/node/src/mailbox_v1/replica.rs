// SPDX-License-Identifier: AGPL-3.0-only
//! Which connections get replica treatment (ADR 0021 section 2.5, "Replica
//! treatment"): no lower timestamp bound, no confirm floor, no admission
//! switch, not forwarded again.
//!
//! Treatment belongs to the **authenticated `PeerId` of the connection**, never
//! to a field of a request. A client that sets the `replica` flag on a `Put` is
//! refused (`INVALID`) before anything else. The node grants it to:
//!
//! - the peers named by `--peer` (spec §4.5), on a connection of the node class;
//! - a member node on the node-to-node endpoint of a private network
//!   (ADR 0018 O8) and a public-network peer that the swarm card admits as a
//!   holder of a mailbox key. **Neither exists in this node yet**: it serves the
//!   public network only and the swarm card has not defined holders, so until
//!   they land the public network has only the configured peers, as the ADR
//!   says. They join [`ReplicaPeers`] when they exist; nothing else may.

use std::collections::HashSet;

use libp2p::PeerId;

use crate::node_proof::ConnectionClass;

/// The peers that get replica treatment.
#[derive(Debug, Clone, Default)]
pub struct ReplicaPeers {
    configured: HashSet<PeerId>,
}

impl ReplicaPeers {
    /// The peers named by `--peer`.
    #[must_use]
    pub fn from_configured(peers: impl IntoIterator<Item = PeerId>) -> Self {
        Self {
            configured: peers.into_iter().collect(),
        }
    }

    /// Whether no peer is configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.configured.is_empty()
    }

    /// Whether the connection authenticated as `peer`, of class `class`, gets
    /// replica treatment: only a configured peer on a connection where a proof
    /// of work verified (ADR 0034 section 2.5: a peer without one is never in the
    /// replica set).
    #[must_use]
    pub fn grants(&self, peer: &PeerId, class: Option<ConnectionClass>) -> bool {
        self.configured.contains(peer) && ConnectionClass::holds_node_privileges(class)
    }
}

#[cfg(test)]
mod tests;
