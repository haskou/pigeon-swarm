// SPDX-License-Identifier: AGPL-3.0-only
//! The peer cache (the networks design, section 4.3.1 item 1): the file
//! and its refusals, the outbound-only writer, and the stale, dial-order and
//! eviction rule. Shared builders live here; each concern is a module.

mod file;
mod refresh;
mod rules;
mod test_dial;
mod write;

use libp2p::{
    Multiaddr, PeerId,
    core::{ConnectedPoint, Endpoint, PeerRecord, transport::PortUse},
    identity::Keypair,
    multiaddr::Protocol,
};
use pigeon_net::dial_filter::DialPolicy;

use super::{CacheEntry, PeerCache, PeerCacheCap, VerifiedOutbound, encode_entries};
use crate::{identity::test_keypair, node_proof::ConnectionClass};

/// The clock of the tests, Unix milliseconds.
const NOW_MS: u64 = 1_800_000_000_000;
const MINUTE_MS: u64 = 60_000;
const HOUR_MS: u64 = 60 * MINUTE_MS;
const DAY_MS: u64 = 24 * HOUR_MS;

/// `/ip4/<ip>/tcp/4001/p2p/<peer>`: the dial form of a cache address.
fn dial_address(ip: [u8; 4], peer: PeerId) -> Multiaddr {
    tcp_address(ip).with(Protocol::P2p(peer))
}

fn tcp_address(ip: [u8; 4]) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::Ip4(ip.into()))
        .with(Protocol::Tcp(4001))
}

/// An entry with one address in the `/16` of `ip`.
fn entry(peer: PeerId, ip: [u8; 4], last_success_ms: u64, failed_dials: u8) -> CacheEntry {
    CacheEntry {
        peer_id: peer,
        addresses: vec![dial_address(ip, peer)],
        last_success_ms,
        failed_dials,
    }
}

fn new_peer() -> PeerId {
    test_keypair().public().to_peer_id()
}

/// `entries` in ascending `PeerId` order, as a canonical file.
fn file_of(mut entries: Vec<CacheEntry>) -> Vec<u8> {
    entries.sort_by_key(|entry| entry.peer_id.to_bytes());
    encode_entries(&entries)
}

/// A cache holding `entries`, loaded through the file decoder.
fn cache_of(entries: Vec<CacheEntry>) -> PeerCache {
    PeerCache::decode(
        &file_of(entries),
        PeerCacheCap::default(),
        DialPolicy::Public,
    )
    .unwrap()
}

/// The facts of one connection, as the node reports them to the cache.
fn dialer(address: Multiaddr) -> ConnectedPoint {
    ConnectedPoint::Dialer {
        address,
        role_override: Endpoint::Dialer,
        port_use: PortUse::Reuse,
    }
}

fn listener(remote: Multiaddr) -> ConnectedPoint {
    ConnectedPoint::Listener {
        local_addr: tcp_address([1, 1, 1, 1]),
        send_back_addr: remote,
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
