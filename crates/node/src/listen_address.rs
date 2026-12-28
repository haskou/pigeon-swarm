// SPDX-License-Identifier: AGPL-3.0-only
//! The two rules about a listen address that the public swarm, the private ones and
//! the configuration share.

use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};

/// Whether `address` is plain TCP: an IP address, a TCP port and nothing else. A
/// private network listens on nothing else, and the node warns about everything else
/// (QUIC, a bare UDP port) on the public one (spec section 4.5).
pub(crate) fn is_plain_tcp_listen(address: &Multiaddr) -> bool {
    matches!(
        address.iter().collect::<Vec<_>>().as_slice(),
        [Protocol::Ip4(_) | Protocol::Ip6(_), Protocol::Tcp(_)]
    )
}

/// `address` in the form a peer dials: ending in `/p2p/<peer id>` of `local`.
pub(crate) fn with_local_peer_id(address: Multiaddr, local: PeerId) -> Multiaddr {
    address.clone().with_p2p(local).unwrap_or(address)
}
