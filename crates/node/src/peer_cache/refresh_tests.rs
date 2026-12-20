// SPDX-License-Identifier: AGPL-3.0-only
//! A refresh of a known peer keeps every group inside its share of the cap, so
//! the file the cache writes always decodes, and a success recorded after a
//! test dial started keeps the candidate.

use libp2p::{
    Multiaddr, PeerId,
    core::{ConnectedPoint, Endpoint, PeerRecord, transport::PortUse},
    identity::Keypair,
    multiaddr::Protocol,
};
use pigeon_net::dial_filter::DialPolicy;

use super::{
    CacheEntry, CacheWrite, PeerCache, PeerCacheCap, TestDialOutcome, VerifiedOutbound,
    encode_entries,
};
use crate::{identity::test_keypair, node_proof::ConnectionClass};

const NOW_MS: u64 = 1_800_000_000_000;
const HOUR_MS: u64 = 3_600_000;

fn address(group: u8, host: u8, peer: PeerId) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::Ip4([group, 1, 0, host].into()))
        .with(Protocol::Tcp(4001))
        .with(Protocol::P2p(peer))
}

/// A default cache that holds one peer for each `(group, host)` of `layout`,
/// each last successful five hours before `NOW_MS`, with the keys of its peers.
fn keyed_cache(layout: &[(u8, u8)]) -> (PeerCache, Vec<Keypair>) {
    let keys: Vec<Keypair> = layout.iter().map(|_| test_keypair()).collect();
    let mut entries: Vec<CacheEntry> = layout
        .iter()
        .zip(&keys)
        .map(|(&(group, host), keypair)| {
            let peer = keypair.public().to_peer_id();
            CacheEntry {
                peer_id: peer,
                addresses: vec![address(group, host, peer)],
                last_success_ms: NOW_MS - 5 * HOUR_MS - u64::from(host),
                failed_dials: 0,
            }
        })
        .collect();
    entries.sort_by_key(|entry| entry.peer_id.to_bytes());
    let cache = PeerCache::decode(
        &encode_entries(&entries),
        PeerCacheCap::default(),
        DialPolicy::Public,
    )
    .unwrap();
    (cache, keys)
}

/// The success of `keypair`'s peer on a connection it answered at `address`.
fn success_at(keypair: &Keypair, address: Multiaddr) -> VerifiedOutbound {
    VerifiedOutbound::new(
        &ConnectedPoint::Dialer {
            address,
            role_override: Endpoint::Dialer,
            port_use: PortUse::Reuse,
        },
        keypair.public().to_peer_id(),
        ConnectionClass::Node,
        &PeerRecord::new(keypair, vec![]).unwrap(),
        DialPolicy::Public,
    )
    .unwrap()
}

fn group_size(cache: &PeerCache, group: u8) -> usize {
    cache
        .entries()
        .iter()
        .filter(|entry| {
            entry.addresses[0]
                .to_string()
                .starts_with(&format!("/ip4/{group}.1."))
        })
        .count()
}

fn reloads(cache: &PeerCache) -> bool {
    PeerCache::decode(&cache.encode(), PeerCacheCap::default(), DialPolicy::Public).is_ok()
}

#[test]
fn a_refresh_into_a_full_group_keeps_the_old_addresses_and_the_file_decodes() {
    let mut layout: Vec<(u8, u8)> = (1..=8).map(|host| (40, host)).collect();
    layout.push((41, 1));
    let (mut cache, keys) = keyed_cache(&layout);
    let mover = &keys[8];
    let peer = mover.public().to_peer_id();
    let old = address(41, 1, peer);
    let write = cache.record_success(success_at(mover, address(40, 99, peer)), NOW_MS);
    assert_eq!(write, CacheWrite::Written);
    assert_eq!(group_size(&cache, 40), 8);
    let kept = cache.entries().iter().find(|e| e.peer_id == peer).unwrap();
    assert_eq!(kept.addresses, vec![old]);
    assert_eq!(kept.last_success_ms, NOW_MS);
    assert!(reloads(&cache));
}

#[test]
fn a_refresh_into_a_group_with_room_moves_the_entry_and_the_file_decodes() {
    // Two entries of a third group count for nothing against group 40.
    let mut layout: Vec<(u8, u8)> = (1..=7).map(|host| (40, host)).collect();
    layout.extend([(42, 1), (42, 2), (41, 1)]);
    let (mut cache, keys) = keyed_cache(&layout);
    let mover = &keys[9];
    let peer = mover.public().to_peer_id();
    let new = address(40, 99, peer);
    cache.record_success(success_at(mover, new.clone()), NOW_MS);
    assert_eq!(group_size(&cache, 40), 8);
    let refreshed = cache.entries().iter().find(|e| e.peer_id == peer).unwrap();
    assert_eq!(refreshed.addresses, vec![new]);
    assert!(reloads(&cache));
}

#[test]
fn a_run_of_refreshes_never_writes_a_file_that_is_refused() {
    let mut layout: Vec<(u8, u8)> = (1..=8).map(|host| (40, host)).collect();
    layout.extend((1..=8).map(|host| (41, host)));
    let (mut cache, keys) = keyed_cache(&layout);
    for (round, keypair) in keys.iter().enumerate() {
        let peer = keypair.public().to_peer_id();
        let group = if round % 2 == 0 { 40 } else { 41 };
        let host = u8::try_from(100 + round).unwrap();
        cache.record_success(success_at(keypair, address(group, host, peer)), NOW_MS);
        assert!(reloads(&cache), "after round {round}");
    }
}

#[test]
fn a_success_after_the_test_dial_started_keeps_the_candidate() {
    let layout: Vec<(u8, u8)> = (0..32_u8)
        .flat_map(|group| (1..=8).map(move |host| (40 + group, host)))
        .collect();
    let (mut cache, keys) = keyed_cache(&layout);
    let newcomer = test_keypair();
    let newcomer_peer = newcomer.public().to_peer_id();
    let write = cache.record_success(
        success_at(&newcomer, address(40, 200, newcomer_peer)),
        NOW_MS,
    );
    let CacheWrite::TestDial { candidate } = write else {
        panic!("{write:?} is not a test dial");
    };
    let candidate_keys = keys
        .iter()
        .find(|keypair| keypair.public().to_peer_id() == candidate)
        .unwrap();
    let again = cache
        .entries()
        .iter()
        .find(|entry| entry.peer_id == candidate)
        .unwrap()
        .addresses[0]
        .clone();
    cache.record_success(success_at(candidate_keys, again), NOW_MS + 1_000);
    let write = cache.resolve_test_dial(candidate, TestDialOutcome::Failed, NOW_MS + 6_000);
    assert_eq!(write, Some(CacheWrite::Dropped));
    let peers: Vec<PeerId> = cache.entries().iter().map(|e| e.peer_id).collect();
    assert!(peers.contains(&candidate));
    assert!(!peers.contains(&newcomer_peer));
}
