// SPDX-License-Identifier: AGPL-3.0-only
//! Whether a connection runs through a circuit relay. The local address says it for a
//! connection that came in, and the dialed address for one that this node opened.

use libp2p::{Multiaddr, multiaddr::Protocol};

/// How a connection reaches the other end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionPath {
    /// From one end to the other.
    Direct,
    /// Through a circuit of a relay.
    Relayed,
}

impl ConnectionPath {
    /// The path of a connection that came in at the address `local` of this node.
    #[must_use]
    pub fn inbound(local: &Multiaddr) -> Self {
        Self::of(local)
    }

    /// The path of a connection that this node opened to `dialed`.
    #[must_use]
    pub fn outbound(dialed: &Multiaddr) -> Self {
        Self::of(dialed)
    }

    fn of(address: &Multiaddr) -> Self {
        if address.iter().any(|part| part == Protocol::P2pCircuit) {
            Self::Relayed
        } else {
            Self::Direct
        }
    }
}

#[cfg(test)]
mod tests;
