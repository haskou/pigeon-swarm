// SPDX-License-Identifier: AGPL-3.0-only
//! The address class that no address learned from the network may carry: port
//! 0, unspecified, loopback, multicast, IPv4 broadcast, link-local and
//! IPv4-mapped IPv6. Another machine can never reach such an address, or it
//! redirects the dial.
//!
//! Two readers share it, so it sits below both: the entry of the public
//! invitation (`invitation`) and the dial filter of `pigeon-net`, which adds
//! the private, documentation and special-purpose ranges on top. Private
//! ranges (RFC 1918, ULA, CGNAT) are not in this class.
//!
//! The resolver of a node name (`pigeon_sdk::node_address::destination`)
//! keeps a smaller class on purpose: it refuses only the unspecified,
//! multicast and broadcast addresses, because a name the user typed may be a
//! node on the same machine or the same network. It asks the three
//! predicates [`in_unspecified_class`], [`in_multicast_class`] and
//! [`in_broadcast_class`], the same ones [`refused_class`] asks, so no second
//! rule says what those three are.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Why an address is in the refused class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClassRefusal {
    /// The port is 0.
    PortZero,
    /// `0.0.0.0` or `::`.
    Unspecified,
    /// `127.0.0.0/8` or `::1`.
    Loopback,
    /// `224.0.0.0/4` or `ff00::/8`.
    Multicast,
    /// `255.255.255.255`.
    Broadcast,
    /// `169.254.0.0/16` or `fe80::/10`.
    LinkLocal,
    /// `::ffff:a.b.c.d`: the IPv4 form is the one to write.
    Ipv4Mapped,
}

/// The refusal of `address` and `port`, or `None` when they are outside the
/// class.
#[must_use]
pub fn refused_class(address: IpAddr, port: u16) -> Option<ClassRefusal> {
    if port == 0 {
        return Some(ClassRefusal::PortZero);
    }
    match address {
        IpAddr::V4(address) => refused_ipv4(address),
        IpAddr::V6(address) => refused_ipv6(address),
    }
}

/// Whether `address` is `0.0.0.0` or `::`.
#[must_use]
pub fn in_unspecified_class(address: impl Into<IpAddr>) -> bool {
    address.into().is_unspecified()
}

/// Whether `address` is in `224.0.0.0/4` or `ff00::/8`.
#[must_use]
pub fn in_multicast_class(address: impl Into<IpAddr>) -> bool {
    address.into().is_multicast()
}

/// Whether `address` is the IPv4 broadcast address `255.255.255.255`; no IPv6
/// address is.
#[must_use]
pub fn in_broadcast_class(address: impl Into<IpAddr>) -> bool {
    matches!(address.into(), IpAddr::V4(address) if address.is_broadcast())
}

fn refused_ipv4(address: Ipv4Addr) -> Option<ClassRefusal> {
    if in_unspecified_class(address) {
        Some(ClassRefusal::Unspecified)
    } else if address.is_loopback() {
        Some(ClassRefusal::Loopback)
    } else if in_multicast_class(address) {
        Some(ClassRefusal::Multicast)
    } else if in_broadcast_class(address) {
        Some(ClassRefusal::Broadcast)
    } else if address.is_link_local() {
        Some(ClassRefusal::LinkLocal)
    } else {
        None
    }
}

fn refused_ipv6(address: Ipv6Addr) -> Option<ClassRefusal> {
    /// The first ten bits of `fe80::/10`.
    const LINK_LOCAL_MASK: u16 = 0xffc0;
    const LINK_LOCAL_PREFIX: u16 = 0xfe80;

    if address.to_ipv4_mapped().is_some() {
        Some(ClassRefusal::Ipv4Mapped)
    } else if in_unspecified_class(address) {
        Some(ClassRefusal::Unspecified)
    } else if address.is_loopback() {
        Some(ClassRefusal::Loopback)
    } else if in_multicast_class(address) {
        Some(ClassRefusal::Multicast)
    } else if address.segments()[0] & LINK_LOCAL_MASK == LINK_LOCAL_PREFIX {
        Some(ClassRefusal::LinkLocal)
    } else {
        None
    }
}

#[cfg(test)]
mod tests;
