// SPDX-License-Identifier: AGPL-3.0-only
//! Whether a connection runs through a circuit relay. The local address says it for a
//! connection that came in, and the dialed address for one that this node opened.

use libp2p::{Multiaddr, PeerId, core::ConnectedPoint, multiaddr::Protocol};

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

    /// The path of the open connection at `point`.
    #[must_use]
    pub fn at(point: &ConnectedPoint) -> Self {
        match point {
            ConnectedPoint::Dialer { address, .. } => Self::outbound(address),
            ConnectedPoint::Listener { local_addr, .. } => Self::inbound(local_addr),
        }
    }

    fn of(address: &Multiaddr) -> Self {
        if address.iter().any(|part| part == Protocol::P2pCircuit) {
            Self::Relayed
        } else {
            Self::Direct
        }
    }
}

/// The relay of `address`: the peer right before its circuit part. `None` when none stands
/// there, and for an address with a second circuit part, which no relay carries.
#[must_use]
pub(crate) fn relay_of(address: &Multiaddr) -> Option<PeerId> {
    let parts: Vec<_> = address.iter().collect();
    let mut circuits = (0..parts.len()).filter(|at| parts[*at] == Protocol::P2pCircuit);
    let circuit = circuits.next()?;
    if circuits.next().is_some() {
        return None;
    }
    match parts.get(circuit.checked_sub(1)?)? {
        Protocol::P2p(relay) => Some(*relay),
        _ => None,
    }
}

#[cfg(test)]
mod relay_tests;
#[cfg(test)]
mod tests;
