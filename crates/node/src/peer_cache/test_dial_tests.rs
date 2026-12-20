// SPDX-License-Identifier: AGPL-3.0-only
//! The life of a test dial: how it ends, how it expires and what it frees.

use libp2p::{
    Multiaddr, PeerId,
    core::{ConnectedPoint, Endpoint, PeerRecord, transport::PortUse},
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
const HANDSHAKE_MS: u64 = 5_000;

/// A full default cache: 32 groups of 8, every entry live and last successful
/// five hours ago, the first entry of a group the oldest.
fn full_cache() -> (PeerCache, Vec<PeerId>) {
    let mut entries: Vec<CacheEntry> = (0..256_u32)
        .map(|index| {
            let peer = test_keypair().public().to_peer_id();
            let group = u8::try_from(40 + index / 8).unwrap();
            let host = u8::try_from(index % 8 + 1).unwrap();
            CacheEntry {
                peer_id: peer,
                addresses: vec![
                    Multiaddr::empty()
                        .with(Protocol::Ip4([group, 1, 0, host].into()))
                        .with(Protocol::Tcp(4001))
                        .with(Protocol::P2p(peer)),
                ],
                last_success_ms: NOW_MS - 5 * HOUR_MS - u64::from(8 - host),
                failed_dials: 0,
            }
        })
        .collect();
    entries.sort_by_key(|entry| entry.peer_id.to_bytes());
    let peers = entries.iter().map(|entry| entry.peer_id).collect();
    let cache = PeerCache::decode(
        &encode_entries(&entries),
        PeerCacheCap::default(),
        DialPolicy::Public,
    )
    .unwrap();
    (cache, peers)
}

fn newcomer_in_group(group: u8) -> (VerifiedOutbound, PeerId) {
    let keypair = test_keypair();
    let peer = keypair.public().to_peer_id();
    let address = Multiaddr::empty()
        .with(Protocol::Ip4([group, 1, 9, 9].into()))
        .with(Protocol::Tcp(4001))
        .with(Protocol::P2p(peer));
    let success = VerifiedOutbound::new(
        &ConnectedPoint::Dialer {
            address,
            role_override: Endpoint::Dialer,
            port_use: PortUse::Reuse,
        },
        peer,
        ConnectionClass::Node,
        &PeerRecord::new(&keypair, vec![]).unwrap(),
        DialPolicy::Public,
    )
    .unwrap();
    (success, peer)
}

fn candidate_of(write: CacheWrite) -> PeerId {
    match write {
        CacheWrite::TestDial { candidate } => candidate,
        CacheWrite::Written | CacheWrite::Replaced(_) | CacheWrite::Dropped => {
            panic!("{write:?} is not a test dial")
        }
    }
}

fn holds(cache: &PeerCache, peer: PeerId) -> bool {
    cache.entries().iter().any(|entry| entry.peer_id == peer)
}

#[test]
fn a_failed_test_dial_gives_the_candidates_place_to_the_newcomer() {
    let (mut cache, _) = full_cache();
    let (success, newcomer) = newcomer_in_group(40);
    let candidate = candidate_of(cache.record_success(success, NOW_MS));
    assert!(!holds(&cache, newcomer));
    let write = cache.resolve_test_dial(candidate, TestDialOutcome::Failed, NOW_MS);
    assert_eq!(write, Some(CacheWrite::Written));
    assert!(holds(&cache, newcomer));
    assert!(!holds(&cache, candidate));
    assert_eq!(cache.entries().len(), 256);
}

#[test]
fn an_answered_test_dial_keeps_the_candidate_refreshed_and_drops_the_newcomer() {
    let (mut cache, _) = full_cache();
    let (success, newcomer) = newcomer_in_group(40);
    let candidate = candidate_of(cache.record_success(success, NOW_MS));
    let write = cache.resolve_test_dial(candidate, TestDialOutcome::Answered, NOW_MS + 1_000);
    assert_eq!(write, Some(CacheWrite::Dropped));
    assert!(!holds(&cache, newcomer));
    let kept = cache
        .entries()
        .iter()
        .find(|entry| entry.peer_id == candidate)
        .unwrap();
    assert_eq!(kept.last_success_ms, NOW_MS + 1_000);
    assert_eq!(kept.failed_dials, 0);
}

#[test]
fn a_test_dial_settles_once_and_only_when_it_is_pending() {
    let (mut cache, peers) = full_cache();
    assert_eq!(
        cache.resolve_test_dial(peers[0], TestDialOutcome::Failed, NOW_MS),
        None
    );
    let (success, _) = newcomer_in_group(40);
    let candidate = candidate_of(cache.record_success(success, NOW_MS));
    assert!(
        cache
            .resolve_test_dial(candidate, TestDialOutcome::Answered, NOW_MS)
            .is_some()
    );
    assert_eq!(
        cache.resolve_test_dial(candidate, TestDialOutcome::Answered, NOW_MS),
        None
    );
}

#[test]
fn a_second_newcomer_for_a_candidate_under_test_is_dropped() {
    let (mut cache, _) = full_cache();
    let (first, _) = newcomer_in_group(40);
    let (second, _) = newcomer_in_group(40);
    assert!(matches!(
        cache.record_success(first, NOW_MS),
        CacheWrite::TestDial { .. }
    ));
    assert_eq!(cache.record_success(second, NOW_MS), CacheWrite::Dropped);
}

#[test]
fn a_settled_test_dial_frees_its_place_among_the_ten() {
    let (mut cache, _) = full_cache();
    let mut candidates = Vec::new();
    for group in 40..50 {
        let (success, _) = newcomer_in_group(group);
        candidates.push(candidate_of(cache.record_success(success, NOW_MS)));
    }
    let (success, _) = newcomer_in_group(50);
    assert_eq!(cache.record_success(success, NOW_MS), CacheWrite::Dropped);
    cache.resolve_test_dial(candidates[3], TestDialOutcome::Answered, NOW_MS);
    let (success, _) = newcomer_in_group(50);
    assert!(matches!(
        cache.record_success(success, NOW_MS),
        CacheWrite::TestDial { .. }
    ));
}

#[test]
fn a_test_dial_that_outlives_the_handshake_timeout_fails() {
    let (mut cache, _) = full_cache();
    let (success, newcomer) = newcomer_in_group(40);
    let candidate = candidate_of(cache.record_success(success, NOW_MS));
    assert_eq!(
        cache.expire_test_dials(NOW_MS + HANDSHAKE_MS - 1, HANDSHAKE_MS),
        Vec::<CacheWrite>::new()
    );
    assert!(holds(&cache, candidate));
    assert_eq!(
        cache.expire_test_dials(NOW_MS + HANDSHAKE_MS, HANDSHAKE_MS),
        vec![CacheWrite::Written]
    );
    assert!(holds(&cache, newcomer));
    assert!(!holds(&cache, candidate));
}
