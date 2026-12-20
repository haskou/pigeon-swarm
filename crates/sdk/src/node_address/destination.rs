// SPDX-License-Identifier: AGPL-3.0-only
//! The one rule on the addresses that a node name resolves to: the adapter that resolves a name
//! calls it on every address, and no other code decides what a refused destination is. It admits
//! loopback, home and local-network addresses, because the person may have typed a node there
//! ([`super::TypedNodes`]); an address that someone else wrote also passes the dial filter of
//! the adapter.

use std::net::IpAddr;

/// An address that a name resolved to and that no node can be at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the name resolves to an address no node can be at")]
pub struct DestinationRefused {
    address: IpAddr,
}

impl DestinationRefused {
    /// The refused address.
    #[must_use]
    pub const fn address(&self) -> IpAddr {
        self.address
    }
}

/// Checks `address`, one of those a name resolved to.
///
/// # Errors
/// [`DestinationRefused`] for the unspecified address, a multicast address and the IPv4
/// broadcast address.
pub fn check_destination(address: IpAddr) -> Result<(), DestinationRefused> {
    let canonical = address.to_canonical();
    let broadcast = matches!(canonical, IpAddr::V4(v4) if v4.is_broadcast());
    if canonical.is_unspecified() || canonical.is_multicast() || broadcast {
        return Err(DestinationRefused { address });
    }
    Ok(())
}
