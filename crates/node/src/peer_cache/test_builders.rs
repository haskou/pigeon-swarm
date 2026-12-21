// SPDX-License-Identifier: AGPL-3.0-only
//! The builders that the tests of the peer cache, of the bootstrap and of the registry share: the
//! clock, a cache entry, the dial forms of an address, the facts of a connection, a cache loaded
//! through the file decoder and a peer with the key that signs for it.

use libp2p::{
    Multiaddr, PeerId,
    core::{ConnectedPoint, Endpoint, transport::PortUse},
    identity::Keypair,
    multiaddr::Protocol,
};
use pigeon_net::dial_filter::DialPolicy;

pub(crate) use super::entry::DAY_MS;
use super::{CacheEntry, PeerCache, PeerCacheCap, encode_entries};
use crate::identity::test_keypair;

/// The clock of the tests, Unix milliseconds.
pub(crate) const NOW_MS: u64 = 1_800_000_000_000;

/// An entry with one address in the `/16` of `ip`.
pub(crate) fn entry(
    peer: PeerId,
    ip: [u8; 4],
    last_success_ms: u64,
    failed_dials: u8,
) -> CacheEntry {
    CacheEntry {
        peer_id: peer,
        addresses: vec![dial_address(ip, peer)],
        last_success_ms,
        failed_dials,
    }
}

/// `/ip4/<ip>/tcp/4001`, an address the public dial filter admits when `ip` is public.
pub(crate) fn tcp_address(ip: [u8; 4]) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::Ip4(ip.into()))
        .with(Protocol::Tcp(4001))
}

/// `tcp_address(ip)` in the dial form of `peer`: `/ip4/<ip>/tcp/4001/p2p/<peer>`.
pub(crate) fn dial_address(ip: [u8; 4], peer: PeerId) -> Multiaddr {
    tcp_address(ip).with(Protocol::P2p(peer))
}

/// The facts of one outbound connection, as the node reports them.
pub(crate) fn dialer(address: Multiaddr) -> ConnectedPoint {
    ConnectedPoint::Dialer {
        address,
        role_override: Endpoint::Dialer,
        port_use: PortUse::Reuse,
    }
}

/// The facts of one inbound connection from `remote`.
pub(crate) fn listener(remote: Multiaddr) -> ConnectedPoint {
    ConnectedPoint::Listener {
        local_addr: tcp_address([1, 1, 1, 1]),
        send_back_addr: remote,
    }
}

/// `entries` in ascending `PeerId` order, as a canonical file.
pub(crate) fn file_of(mut entries: Vec<CacheEntry>) -> Vec<u8> {
    entries.sort_by_key(|entry| entry.peer_id.to_bytes());
    encode_entries(&entries)
}

/// A cache holding `entries` under `policy`, loaded through the file decoder.
pub(crate) fn cache_of(entries: Vec<CacheEntry>, policy: DialPolicy) -> PeerCache {
    PeerCache::decode(&file_of(entries), PeerCacheCap::default(), policy).unwrap()
}

/// A peer of a test, with the key that signs for it.
pub(crate) struct Peer {
    pub(crate) key: Keypair,
    pub(crate) id: PeerId,
}

pub(crate) fn peer() -> Peer {
    let key = test_keypair();
    let id = key.public().to_peer_id();
    Peer { key, id }
}

/// The id of a new test peer, for a test that needs no key.
pub(crate) fn new_peer() -> PeerId {
    peer().id
}
