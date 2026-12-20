// SPDX-License-Identifier: AGPL-3.0-only
//! The peer cache (the networks design, section 4.3.1 item 1): the file
//! and its refusals, the outbound-only writer, and the stale, dial-order and
//! eviction rule. Shared builders live here; each concern is a module.

mod file;
mod refresh;
mod rules;
mod test_dial;
mod write;

use libp2p::{Multiaddr, PeerId, core::PeerRecord, identity::Keypair};
use pigeon_net::dial_filter::DialPolicy;

use super::{
    CacheEntry, PeerCache, PeerCacheCap, VerifiedOutbound, encode_entries,
    test_builders::{
        DAY_MS, NOW_MS, cache_of, dial_address, dialer, file_of, listener, new_peer, tcp_address,
    },
};
use crate::node_proof::ConnectionClass;

const MINUTE_MS: u64 = 60_000;
const HOUR_MS: u64 = 60 * MINUTE_MS;

/// An entry with one address in the `/16` of `ip`.
fn entry(peer: PeerId, ip: [u8; 4], last_success_ms: u64, failed_dials: u8) -> CacheEntry {
    CacheEntry {
        peer_id: peer,
        addresses: vec![dial_address(ip, peer)],
        last_success_ms,
        failed_dials,
    }
}

/// A signed peer record of `keypair` listing `addresses`.
fn record(keypair: &Keypair, addresses: Vec<Multiaddr>) -> PeerRecord {
    PeerRecord::new(keypair, addresses).unwrap()
}

/// An outbound success of `keypair`'s peer, dialled at `ip`, with a proof
/// verified and an empty signed record.
fn success_at(keypair: &Keypair, ip: [u8; 4]) -> VerifiedOutbound {
    let peer = keypair.public().to_peer_id();
    VerifiedOutbound::new(
        &dialer(dial_address(ip, peer)),
        peer,
        ConnectionClass::Node,
        &record(keypair, vec![]),
        DialPolicy::Public,
    )
    .unwrap()
}

fn peers_of(cache: &PeerCache) -> Vec<PeerId> {
    cache.entries().iter().map(|entry| entry.peer_id).collect()
}

/// The one entry of `cache`; a cache with any other count fails the test by
/// assertion.
fn only_entry(cache: &PeerCache) -> &CacheEntry {
    assert_eq!(cache.entries().len(), 1, "one entry expected");
    &cache.entries()[0]
}
