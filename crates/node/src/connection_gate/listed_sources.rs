// SPDX-License-Identifier: AGPL-3.0-only
//! The addresses that a private network keeps handshake slots for: those of its
//! `--private-peer` list (ADR 0021 section 2.0, "Handshake slots for the listed peers of
//! a private network").
//!
//! The whole address counts, never a prefix, which strangers at the same hoster share.
//! An IPv4-mapped IPv6 address is its IPv4 address, because a dual-stack socket reports
//! IPv4 that way. No other form that embeds an IPv4 address is: a relay on the route would
//! get the slots of the address it embeds.

use std::{collections::HashSet, net::IpAddr};

use libp2p::Multiaddr;

use super::source_prefix::source_ip;

/// Handshake slots of one listed address: a dead handshake that waits for its timeout
/// beside a live one, or two nodes behind one address. The smallest number that covers
/// both cases, not a measured one (ADR 0021 section 2.0).
pub(crate) const HANDSHAKE_SLOTS_PER_LISTED_ADDRESS: u32 = 2;

/// The distinct addresses that hold handshake slots. Empty on the public instance and in
/// a private network that lists no peer.
///
/// **`Debug` prints how many there are and no address**: a log reaches the disk.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ListedSources(HashSet<IpAddr>);

impl ListedSources {
    /// The first IP address of each of `addresses`. One with no IP address lists nothing.
    #[must_use]
    pub fn from_addresses<'address>(
        addresses: impl IntoIterator<Item = &'address Multiaddr>,
    ) -> Self {
        Self(
            addresses
                .into_iter()
                .filter_map(source_ip)
                .map(|address| address.to_canonical())
                .collect(),
        )
    }

    /// The listed address that `remote` comes from, from any port, or `None` when its
    /// address is not listed.
    pub(crate) fn listed(&self, remote: &Multiaddr) -> Option<IpAddr> {
        let address = source_ip(remote)?.to_canonical();
        self.0.contains(&address).then_some(address)
    }

    /// The handshake slots that all listed addresses hold together, which nobody else gets.
    pub(crate) fn reserve(&self) -> u32 {
        u32::try_from(self.0.len())
            .unwrap_or(u32::MAX)
            .saturating_mul(HANDSHAKE_SLOTS_PER_LISTED_ADDRESS)
    }
}

impl std::fmt::Debug for ListedSources {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "ListedSources({} addresses)", self.0.len())
    }
}
