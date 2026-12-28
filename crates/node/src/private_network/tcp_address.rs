// SPDX-License-Identifier: AGPL-3.0-only
//! The one form of address that a private network connects over: direct TCP.
//!
//! An allowlist over the whole sequence of components, never over a prefix: the
//! TCP transport of `libp2p` reads an address from its end and ignores what
//! stands before the IP, so an address it can dial is not yet one of this form.

use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};

use crate::connection_gate::ConnectionPath;

/// Why an address is not the direct TCP address of the expected peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AddressRefusal {
    /// The address goes through a relay.
    #[error("the address goes through a relay")]
    Relayed,
    /// The address has no component.
    #[error("the address is empty")]
    Empty,
    /// The address is not an IP address and a TCP port with nothing else after
    /// them but a peer id.
    #[error("the address is not a plain TCP address")]
    NotPlainTcp,
    /// The TCP port is 0, which no peer listens on.
    #[error("the TCP port of the address is 0")]
    PortZero,
    /// The address names a peer that is not the expected one, or names a peer
    /// where none is known yet.
    #[error("the address names a peer that is not the expected one")]
    UnexpectedPeer,
}

/// Accepts exactly `/ip4` or `/ip6`, then `/tcp` with a port other than 0, then
/// at most one `/p2p` that names `expected_peer`. With no expected peer, any
/// `/p2p` is refused.
///
/// # Errors
/// The [`AddressRefusal`] of the first rule that the address breaks; a relayed
/// address is [`AddressRefusal::Relayed`] whatever else it holds.
pub fn check_tcp_address(
    address: &Multiaddr,
    expected_peer: Option<PeerId>,
) -> Result<(), AddressRefusal> {
    if ConnectionPath::outbound(address) == ConnectionPath::Relayed {
        return Err(AddressRefusal::Relayed);
    }
    let mut components = address.iter();
    match components.next() {
        Some(Protocol::Ip4(_) | Protocol::Ip6(_)) => {}
        None => return Err(AddressRefusal::Empty),
        Some(_) => return Err(AddressRefusal::NotPlainTcp),
    }
    match components.next() {
        Some(Protocol::Tcp(0)) => return Err(AddressRefusal::PortZero),
        Some(Protocol::Tcp(_)) => {}
        _ => return Err(AddressRefusal::NotPlainTcp),
    }
    match (components.next(), components.next()) {
        (None, _) => Ok(()),
        (Some(Protocol::P2p(named)), None) if Some(named) == expected_peer => Ok(()),
        (Some(Protocol::P2p(_)), None) => Err(AddressRefusal::UnexpectedPeer),
        _ => Err(AddressRefusal::NotPlainTcp),
    }
}

#[cfg(test)]
mod tests;
