// SPDX-License-Identifier: AGPL-3.0-only
//! Which connections get replica treatment (ADR 0021 section 2.5, "Replica
//! treatment"): no lower timestamp bound, no confirm floor, no admission
//! switch, not forwarded again.
//!
//! Treatment belongs to the **authenticated `PeerId` of the connection**, never
//! to a field of a request. A client that sets the `replica` flag on a `Put` is
//! refused (`INVALID`) before anything else. The node grants it to:
//!
//! - the peers named by `--peer` (spec §4.5);
//! - a member node on the node-to-node endpoint of a private network (spec §4.2;
//!   ADR 0018 O8) and a public-network peer that the swarm card admits as a
//!   holder of a mailbox key. **Neither exists in this node yet**: it serves the
//!   public network only and the swarm card has not defined holders, so until
//!   they land the public network has only the configured peers, as the ADR
//!   says. They join [`ReplicaPeers`] when they exist; nothing else may.

use std::collections::HashSet;

use libp2p::PeerId;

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

    /// Whether the connection authenticated as `peer` gets replica treatment.
    #[must_use]
    pub fn grants(&self, peer: &PeerId) -> bool {
        self.configured.contains(peer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_configured_peer_gets_replica_treatment() {
        let (configured, stranger) = (PeerId::random(), PeerId::random());
        let peers = ReplicaPeers::from_configured([configured]);
        assert!(peers.grants(&configured));
        assert!(!peers.grants(&stranger));
    }

    #[test]
    fn a_node_with_no_peers_grants_nobody() {
        assert!(!ReplicaPeers::default().grants(&PeerId::random()));
    }
}
