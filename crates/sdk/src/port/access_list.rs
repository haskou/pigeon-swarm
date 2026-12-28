// SPDX-License-Identifier: AGPL-3.0-only
//! What a node answers to the proof of an account (ADR 0039 section 2.1).

use crate::identifiers::NetworkId;

/// The networks of one node that one account is in, as the node says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessList {
    networks: Vec<NetworkId>,
    incomplete: bool,
}

impl AccessList {
    /// The answer that lists `networks`. `incomplete` is the mark of a node that could not read
    /// whether the account is in one more network.
    #[must_use]
    pub const fn new(networks: Vec<NetworkId>, incomplete: bool) -> Self {
        Self {
            networks,
            incomplete,
        }
    }

    /// Whether the node says that it serves `network` to the account; `None` when the list leaves
    /// it out and says itself that it may lack a network.
    #[must_use]
    pub fn serves(&self, network: &NetworkId) -> Option<bool> {
        let listed = self.networks.contains(network);
        (listed || !self.incomplete).then_some(listed)
    }
}
