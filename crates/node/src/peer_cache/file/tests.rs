// SPDX-License-Identifier: AGPL-3.0-only
//! The refusals of the file decoder that the shared cache tests do not reach:
//! the header, a repeated address, a `PeerId` that is not a node key, the
//! entries a lowered cap drops and the group a lowered cap refuses whole.

use libp2p::{Multiaddr, PeerId, identity, multiaddr::Protocol};
use pigeon_net::dial_filter::DialPolicy;

use super::{PeerCacheFileError, decode_entries, encode_entries};
use crate::{
    identity::test_keypair,
    peer_cache::{CacheEntry, PeerCache, PeerCacheCap},
};

fn address(ip: [u8; 4], peer: PeerId) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::Ip4(ip.into()))
        .with(Protocol::Tcp(4001))
        .with(Protocol::P2p(peer))
}

fn entry_at(ip: [u8; 4], last_success_ms: u64, failed_dials: u8) -> CacheEntry {
    let peer = test_keypair().public().to_peer_id();
    CacheEntry {
        peer_id: peer,
        addresses: vec![address(ip, peer)],
        last_success_ms,
        failed_dials,
    }
}

fn sorted(mut entries: Vec<CacheEntry>) -> Vec<CacheEntry> {
    entries.sort_by_key(|entry| entry.peer_id.to_bytes());
    entries
}

fn refused(bytes: &[u8]) -> Option<PeerCacheFileError> {
    decode_entries(bytes, PeerCacheCap::default()).err()
}

fn one_entry_file() -> Vec<u8> {
    encode_entries(&[entry_at([40, 1, 0, 1], 5, 0)])
}

#[test]
fn a_wrong_magic_or_version_is_refused() {
    for position in 0..5 {
        let mut bytes = one_entry_file();
        bytes[position] ^= 1;
        assert_eq!(
            refused(&bytes),
            Some(PeerCacheFileError::NotCanonical),
            "{position}"
        );
    }
}

#[test]
fn a_count_that_the_entries_do_not_match_is_refused() {
    let mut more = one_entry_file();
    more[6] = 2;
    assert_eq!(refused(&more), Some(PeerCacheFileError::NotCanonical));
    let mut fewer = encode_entries(&sorted(vec![
        entry_at([40, 1, 0, 1], 5, 0),
        entry_at([41, 1, 0, 1], 5, 0),
    ]));
    fewer[6] = 1;
    assert_eq!(refused(&fewer), Some(PeerCacheFileError::NotCanonical));
}

#[test]
fn a_repeated_address_of_one_entry_is_refused() {
    let peer = test_keypair().public().to_peer_id();
    let repeated = CacheEntry {
        peer_id: peer,
        addresses: vec![address([40, 1, 0, 1], peer), address([40, 1, 0, 1], peer)],
        last_success_ms: 5,
        failed_dials: 0,
    };
    assert_eq!(
        refused(&encode_entries(&[repeated])),
        Some(PeerCacheFileError::NotCanonical)
    );
}

#[test]
fn an_internal_address_loads_and_is_left_to_the_filter_at_dial() {
    let entries = decode_entries(
        &encode_entries(&[entry_at([10, 0, 0, 1], 5, 0)]),
        PeerCacheCap::default(),
    )
    .unwrap();
    assert_eq!(entries.len(), 1);
}

#[test]
fn a_peer_id_that_is_not_a_node_key_is_refused() {
    // The neutral element of the curve is a point of order one: a valid
    // Ed25519 `PeerId` form that no node key may be.
    let mut neutral = [0_u8; 32];
    neutral[0] = 1;
    let key = identity::ed25519::PublicKey::try_from_bytes(&neutral).unwrap();
    let peer = identity::PublicKey::from(key).to_peer_id();
    let entry = CacheEntry {
        peer_id: peer,
        addresses: vec![address([40, 1, 0, 1], peer)],
        last_success_ms: 5,
        failed_dials: 0,
    };
    assert_eq!(
        refused(&encode_entries(&[entry])),
        Some(PeerCacheFileError::NotCanonical)
    );
}

#[test]
fn a_file_over_a_lowered_cap_drops_the_oldest_success_and_then_the_most_failed() {
    // 257 entries in 33 groups of at most 8: one over the cap of 256.
    let mut entries: Vec<CacheEntry> = (0..256_u32)
        .map(|index| {
            let group = u8::try_from(40 + index / 8).unwrap();
            let host = u8::try_from(index % 8 + 1).unwrap();
            entry_at([group, 1, 0, host], 1_000, 0)
        })
        .collect();
    let failed = entry_at([200, 1, 0, 1], 1_000, 9);
    let failed_peer = failed.peer_id;
    entries.push(failed);
    let cache = PeerCache::decode(
        &encode_entries(&sorted(entries)),
        PeerCacheCap::default(),
        DialPolicy::Public,
    )
    .unwrap();
    assert_eq!(cache.entries().len(), 256);
    assert!(
        cache
            .entries()
            .iter()
            .all(|entry| entry.peer_id != failed_peer)
    );
}

#[test]
fn a_group_over_the_lowered_per_group_cap_refuses_the_whole_file() {
    // At 4096 entries a group holds 128; at 256 it holds 8.
    let wide = PeerCacheCap::new(4_096).unwrap();
    let entries = sorted(
        (1..=9)
            .map(|host| entry_at([40, 1, 0, host], u64::from(host), 0))
            .collect(),
    );
    let file = encode_entries(&entries);
    assert!(decode_entries(&file, wide).is_ok());
    assert_eq!(
        decode_entries(&file, PeerCacheCap::default()).err(),
        Some(PeerCacheFileError::NotCanonical)
    );
}
