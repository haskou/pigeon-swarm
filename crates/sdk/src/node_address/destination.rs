// SPDX-License-Identifier: AGPL-3.0-only
//! The one rule on the addresses that a node name resolves to: the adapter that resolves a name
//! calls it on every address, and no other code decides what a refused destination is. It admits
//! loopback, home and local-network addresses, because the person may have typed a node there
//! ([`super::TypedNodes`]); an address that someone else wrote also passes the dial filter of
//! the adapter.
//!
//! The class is a part of `pigeon_proto::address_class`: the unspecified, multicast and
//! broadcast members that class refuses everywhere, asked through the same three predicates. The
//! loopback and link-local members stay allowed here, and an IPv4-mapped address is judged as the
//! IPv4 address it holds.

use std::net::IpAddr;

use pigeon_proto::address_class::{in_broadcast_class, in_multicast_class, in_unspecified_class};

/// An address that a name resolved to and that no node can be at. It carries no address: the
/// answer of a lookup is network input, and the adapter reports the refusal as
/// [`ConnectFailure::DestinationRefused`](super::ConnectFailure::DestinationRefused).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the name resolves to an address no node can be at")]
#[non_exhaustive]
pub struct DestinationRefused;

/// Checks `address`, one of those a name resolved to.
///
/// # Errors
/// [`DestinationRefused`] for the unspecified address, a multicast address and the IPv4
/// broadcast address.
pub fn check_destination(address: IpAddr) -> Result<(), DestinationRefused> {
    let canonical = address.to_canonical();
    if in_unspecified_class(canonical)
        || in_multicast_class(canonical)
        || in_broadcast_class(canonical)
    {
        return Err(DestinationRefused);
    }
    Ok(())
}
