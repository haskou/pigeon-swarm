// SPDX-License-Identifier: AGPL-3.0-only
//! The limits that the unit tests of the gate and of its ledger start from.

use std::{collections::HashSet, time::Duration};

use libp2p::PeerId;

use super::{GateConfig, GateLimits, ListedSources, PrefixLengths};

/// Limits that bind nothing in a small test: each test lowers the ones it is about.
pub(super) const WIDE: GateLimits = GateLimits {
    max_pending_incoming: 100,
    max_pending_quic: 100,
    max_established_incoming: 100,
    max_established_per_peer: 100,
    max_incoming_per_prefix: 100,
    max_pending_per_prefix: 100,
    max_pending_per_ipv6_48: 100,
    max_incoming_per_ipv6_48: 100,
    max_pending_per_ipv6_32: 100,
    max_incoming_per_ipv6_32: 100,
    peer_reserved_slots: 0,
    handshake_timeout: Duration::from_secs(5),
    prefixes: match PrefixLengths::new(32, 56) {
        Ok(prefixes) => prefixes,
        Err(_) => panic!("valid prefix lengths"),
    },
};

/// [`WIDE`] with an IPv4 prefix of 24 bits, so that two addresses share one.
pub(super) const WIDE_BY_IPV4_24: GateLimits = GateLimits {
    prefixes: match PrefixLengths::new(24, 56) {
        Ok(prefixes) => prefixes,
        Err(_) => panic!("valid prefix lengths"),
    },
    ..WIDE
};

/// A gate under `limits` with the reserve for `configured_peers` and no listed address.
pub(super) fn gate_config(
    limits: GateLimits,
    configured_peers: impl IntoIterator<Item = PeerId>,
) -> GateConfig {
    GateConfig {
        limits,
        configured_peers: HashSet::from_iter(configured_peers),
        listed_sources: ListedSources::default(),
        max_waiting_quic: 256,
    }
}
