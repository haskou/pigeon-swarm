// SPDX-License-Identifier: AGPL-3.0-only
//! Who opened a connection: this node or a peer (ADR 0034 section 2.4).
//!
//! A hole punch makes this node dial because a peer asked for it, so the
//! direction alone does not say it. Such a dial has the listener role, and only a
//! hole punch sets that role.

use libp2p::{
    Multiaddr,
    core::{ConnectedPoint, Endpoint},
};

/// Whether a dial in `role` is one that this node chose to make. A dial in the
/// listener role is one that a peer made it open, and counts as incoming.
#[must_use]
pub(crate) const fn is_own_dial(role: Endpoint) -> bool {
    matches!(role, Endpoint::Dialer)
}

/// Who opened a connection, with the address of the other end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenedBy<'a> {
    /// This node chose to dial `address`.
    ThisNode {
        /// The address dialed.
        address: &'a Multiaddr,
    },
    /// A peer connected in from `source`, or made this node dial it there.
    Peer {
        /// The address the connection counts against.
        source: &'a Multiaddr,
    },
}

impl<'a> OpenedBy<'a> {
    /// Who opened the connection at `point`.
    #[must_use]
    pub(crate) const fn of(point: &'a ConnectedPoint) -> Self {
        match point {
            ConnectedPoint::Dialer {
                address,
                role_override,
                ..
            } => {
                if is_own_dial(*role_override) {
                    Self::ThisNode { address }
                } else {
                    Self::Peer { source: address }
                }
            }
            ConnectedPoint::Listener { send_back_addr, .. } => Self::Peer {
                source: send_back_addr,
            },
        }
    }
}

/// The connection of a hole punch, for the tests of every place that asks who
/// opened a connection.
#[cfg(test)]
pub(crate) mod test_support {
    use libp2p::{
        Multiaddr,
        core::{ConnectedPoint, Endpoint, transport::PortUse},
    };

    /// The facts of a connection that a peer made this node open to `address`.
    pub(crate) fn punched(address: Multiaddr) -> ConnectedPoint {
        ConnectedPoint::Dialer {
            address,
            role_override: Endpoint::Listener,
            port_use: PortUse::Reuse,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{OpenedBy, test_support::punched};
    use crate::peer_cache::test_builders::{dialer, listener, tcp_address};

    #[test]
    fn only_a_dial_in_the_dialer_role_is_opened_by_this_node() {
        let address = tcp_address([203, 0, 114, 7]);
        assert_eq!(
            OpenedBy::of(&dialer(address.clone())),
            OpenedBy::ThisNode { address: &address }
        );
        assert_eq!(
            OpenedBy::of(&punched(address.clone())),
            OpenedBy::Peer { source: &address }
        );
        assert_eq!(
            OpenedBy::of(&listener(address.clone())),
            OpenedBy::Peer { source: &address }
        );
    }
}
