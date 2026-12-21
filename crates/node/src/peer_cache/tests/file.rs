// SPDX-License-Identifier: AGPL-3.0-only
//! The cache file: the size cap checked before decode, the one canonical
//! encoding and the per-group cap. The load from disk and its log line are
//! tested in `store/tests.rs`.

use libp2p::{Multiaddr, identity, multiaddr::Protocol};
use pigeon_net::dial_filter::DialPolicy;

use super::{
    CacheEntry, DAY_MS, NOW_MS, PeerCache, PeerCacheCap, cache_of, dial_address, encode_entries,
    entry, file_of, new_peer, only_entry, peers_of,
};
use crate::peer_cache::{PeerCacheFileError, max_file_bytes};

fn decode(bytes: &[u8]) -> Result<PeerCache, PeerCacheFileError> {
    PeerCache::decode(bytes, PeerCacheCap::default(), DialPolicy::Public)
}

/// `count` entries spread over `/16` groups, at most `per_group` per group.
fn spread(count: usize, per_group: usize) -> Vec<CacheEntry> {
    (0..count)
        .map(|index| {
            let group = u8::try_from(40 + index / per_group).unwrap();
            let host = u8::try_from(index % per_group + 1).unwrap();
            entry(new_peer(), [group, 1, 0, host], NOW_MS - DAY_MS, 0)
        })
        .collect()
}

/// The largest entry: eight 64-byte `/ip6/.../udp/.../quic-v1/p2p` addresses
/// in one `/32`, every number field at its maximum.
fn largest_entry(group: u16) -> CacheEntry {
    let peer = new_peer();
    let addresses = (1..=8_u16)
        .map(|host| {
            let ip = std::net::Ipv6Addr::new(0x2a00, group, 0, 0, 0, 0, 0, host);
            Multiaddr::empty()
                .with(Protocol::Ip6(ip))
                .with(Protocol::Udp(65_535))
                .with(Protocol::QuicV1)
                .with(Protocol::P2p(peer))
        })
        .collect();
    CacheEntry {
        peer_id: peer,
        addresses,
        last_success_ms: u64::MAX,
        failed_dials: u8::MAX,
    }
}

// --- the size cap -------------------------------------------------------------------

#[test]
fn the_largest_file_at_the_cap_loads_and_is_exactly_the_size_cap() {
    let cap = PeerCacheCap::default();
    let entries: Vec<CacheEntry> = (0..256_u16)
        .map(|index| largest_entry(1 + index / 8))
        .collect();
    let bytes = file_of(entries);
    assert_eq!(u64::try_from(bytes.len()).unwrap(), max_file_bytes(cap));
    assert_eq!(decode(&bytes).unwrap().entries().len(), 256);
}

#[test]
fn the_size_cap_grows_with_the_entry_cap() {
    let small = max_file_bytes(PeerCacheCap::new(256).unwrap());
    let large = max_file_bytes(PeerCacheCap::new(4_096).unwrap());
    assert!(large > small);
    let per_entry = (large - small) / (4_096 - 256);
    assert_eq!(
        small % per_entry,
        large % per_entry,
        "header + cap x largest entry"
    );
}

#[test]
fn a_file_one_byte_over_the_size_cap_is_refused_as_too_large() {
    let cap = PeerCacheCap::default();
    let bytes = vec![0_u8; usize::try_from(max_file_bytes(cap) + 1).unwrap()];
    assert_eq!(decode(&bytes).err(), Some(PeerCacheFileError::TooLarge));
}

// --- canonical form: each refusal ------------------------------------------------------

#[test]
fn an_empty_cache_round_trips() {
    let empty = PeerCache::empty(PeerCacheCap::default(), DialPolicy::Public);
    let bytes = empty.encode();
    assert!(decode(&bytes).unwrap().entries().is_empty());
    assert!(!bytes.is_empty(), "an empty cache still has its header");
}

#[test]
fn an_empty_file_is_not_canonical() {
    assert_eq!(decode(&[]).err(), Some(PeerCacheFileError::NotCanonical));
}

#[test]
fn a_cache_round_trips_byte_for_byte() {
    let bytes = file_of(spread(20, 4));
    let cache = decode(&bytes).unwrap();
    assert_eq!(cache.encode(), bytes);
    assert_eq!(cache.entries().len(), 20);
}

#[test]
fn a_trailing_byte_is_refused() {
    let mut bytes = file_of(spread(3, 3));
    bytes.push(0);
    assert_eq!(decode(&bytes).err(), Some(PeerCacheFileError::NotCanonical));
}

#[test]
fn a_truncated_file_is_refused_at_every_length() {
    let bytes = file_of(spread(2, 2));
    assert_ne!(bytes.len(), 0);
    for length in 0..bytes.len() {
        assert_eq!(
            decode(&bytes[..length]).err(),
            Some(PeerCacheFileError::NotCanonical),
            "{length}"
        );
    }
}

#[test]
fn entries_out_of_peer_id_order_are_refused() {
    let mut entries = spread(2, 2);
    entries.sort_by_key(|entry| entry.peer_id.to_bytes());
    entries.reverse();
    assert_eq!(
        decode(&encode_entries(&entries)).err(),
        Some(PeerCacheFileError::NotCanonical)
    );
}

#[test]
fn a_repeated_peer_id_is_refused() {
    let peer = new_peer();
    let entries = vec![
        entry(peer, [40, 1, 0, 1], NOW_MS, 0),
        entry(peer, [41, 1, 0, 1], NOW_MS, 0),
    ];
    assert_eq!(
        decode(&encode_entries(&entries)).err(),
        Some(PeerCacheFileError::NotCanonical)
    );
}

#[test]
fn eight_addresses_load_and_nine_are_refused() {
    let peer = new_peer();
    let addresses = |count: u8| -> Vec<Multiaddr> {
        (1..=count)
            .map(|host| dial_address([40, 1, 0, host], peer))
            .collect()
    };
    let eight = CacheEntry {
        peer_id: peer,
        addresses: addresses(8),
        last_success_ms: NOW_MS,
        failed_dials: 0,
    };
    assert_eq!(
        only_entry(&decode(&encode_entries(&[eight])).unwrap())
            .addresses
            .len(),
        8
    );
    let nine = CacheEntry {
        peer_id: peer,
        addresses: addresses(9),
        last_success_ms: NOW_MS,
        failed_dials: 0,
    };
    assert_eq!(
        decode(&encode_entries(&[nine])).err(),
        Some(PeerCacheFileError::NotCanonical)
    );
}

#[test]
fn an_entry_without_an_address_is_refused() {
    let empty = CacheEntry {
        peer_id: new_peer(),
        addresses: vec![],
        last_success_ms: NOW_MS,
        failed_dials: 0,
    };
    assert_eq!(
        decode(&encode_entries(&[empty])).err(),
        Some(PeerCacheFileError::NotCanonical)
    );
}

#[test]
fn an_address_that_names_another_peer_is_refused() {
    let (peer, other) = (new_peer(), new_peer());
    let edited = CacheEntry {
        peer_id: peer,
        addresses: vec![dial_address([40, 1, 0, 1], other)],
        last_success_ms: NOW_MS,
        failed_dials: 0,
    };
    assert_eq!(
        decode(&encode_entries(&[edited])).err(),
        Some(PeerCacheFileError::NotCanonical)
    );
}

#[test]
fn an_address_outside_the_four_shapes_is_refused() {
    let peer = new_peer();
    for text in [
        "/dns4/example.org/tcp/4001",
        "/ip4/40.1.0.1/tcp/4001/ws",
        "/ip4/40.1.0.1/udp/4001",
    ] {
        let address: Multiaddr = text.parse().unwrap();
        let entry = CacheEntry {
            peer_id: peer,
            addresses: vec![address.with(Protocol::P2p(peer))],
            last_success_ms: NOW_MS,
            failed_dials: 0,
        };
        assert_eq!(
            decode(&encode_entries(&[entry])).err(),
            Some(PeerCacheFileError::NotCanonical),
            "{text}"
        );
    }
}

// --- the header and the entry forms -----------------------------------------------------

fn one_entry_file() -> Vec<u8> {
    file_of(vec![entry(new_peer(), [40, 1, 0, 1], 5, 0)])
}

#[test]
fn a_wrong_magic_or_version_is_refused() {
    for position in 0..5 {
        let mut bytes = one_entry_file();
        bytes[position] ^= 1;
        assert_eq!(
            decode(&bytes).err(),
            Some(PeerCacheFileError::NotCanonical),
            "{position}"
        );
    }
}

#[test]
fn a_count_that_the_entries_do_not_match_is_refused() {
    let mut more = one_entry_file();
    more[6] = 2;
    assert_eq!(decode(&more).err(), Some(PeerCacheFileError::NotCanonical));
    let mut fewer = file_of(vec![
        entry(new_peer(), [40, 1, 0, 1], 5, 0),
        entry(new_peer(), [41, 1, 0, 1], 5, 0),
    ]);
    fewer[6] = 1;
    assert_eq!(decode(&fewer).err(), Some(PeerCacheFileError::NotCanonical));
}

#[test]
fn a_repeated_address_of_one_entry_is_refused() {
    let peer = new_peer();
    let repeated = CacheEntry {
        peer_id: peer,
        addresses: vec![
            dial_address([40, 1, 0, 1], peer),
            dial_address([40, 1, 0, 1], peer),
        ],
        last_success_ms: 5,
        failed_dials: 0,
    };
    assert_eq!(
        decode(&file_of(vec![repeated])).err(),
        Some(PeerCacheFileError::NotCanonical)
    );
}

#[test]
fn an_internal_address_loads_and_is_left_to_the_filter_at_dial() {
    let file = file_of(vec![entry(new_peer(), [10, 0, 0, 1], 5, 0)]);
    assert_eq!(decode(&file).unwrap().entries().len(), 1);
}

#[test]
fn a_peer_id_that_is_not_a_node_key_is_refused() {
    // The neutral element of the curve is a point of order one: a valid
    // Ed25519 `PeerId` form that no node key may be.
    let mut neutral = [0_u8; 32];
    neutral[0] = 1;
    let key = identity::ed25519::PublicKey::try_from_bytes(&neutral).unwrap();
    let peer = identity::PublicKey::from(key).to_peer_id();
    let file = file_of(vec![entry(peer, [40, 1, 0, 1], 5, 0)]);
    assert_eq!(decode(&file).err(), Some(PeerCacheFileError::NotCanonical));
}

// --- the per-group cap holds in the file ------------------------------------------------

#[test]
fn eight_entries_of_one_group_load_at_the_per_group_cap() {
    assert_eq!(decode(&file_of(spread(8, 8))).unwrap().entries().len(), 8);
}

#[test]
fn nine_entries_of_one_ipv4_slash_16_refuse_the_whole_file() {
    let mut entries = spread(40, 4);
    entries.extend((1..=9).map(|host| entry(new_peer(), [90, 9, host, 1], NOW_MS, 0)));
    assert_eq!(
        decode(&file_of(entries)).err(),
        Some(PeerCacheFileError::NotCanonical)
    );
}

#[test]
fn nine_entries_of_one_ipv6_slash_32_refuse_the_whole_file() {
    let entries = (1..=9_u16)
        .map(|host| {
            let peer = new_peer();
            let ip = std::net::Ipv6Addr::new(0x2a00, 0x1450, host, 0, 0, 0, 0, 1);
            CacheEntry {
                peer_id: peer,
                addresses: vec![
                    Multiaddr::empty()
                        .with(Protocol::Ip6(ip))
                        .with(Protocol::Tcp(4001))
                        .with(Protocol::P2p(peer)),
                ],
                last_success_ms: NOW_MS,
                failed_dials: 0,
            }
        })
        .collect();
    assert_eq!(
        decode(&file_of(entries)).err(),
        Some(PeerCacheFileError::NotCanonical)
    );
}

#[test]
fn the_per_group_cap_follows_the_configured_cap() {
    // floor(4096 / 32) = 128 per group: nine in one /16 load at that cap.
    let bytes = file_of(spread(9, 9));
    let cap = PeerCacheCap::new(4_096).unwrap();
    assert_eq!(
        PeerCache::decode(&bytes, cap, DialPolicy::Public)
            .unwrap()
            .entries()
            .len(),
        9
    );
}

#[test]
fn entries_over_the_configured_cap_are_dropped_stale_first_at_load() {
    let mut entries = spread(256, 8);
    let stale = entry(new_peer(), [200, 1, 0, 1], NOW_MS - 40 * DAY_MS, 0);
    let stale_peer = stale.peer_id;
    entries.push(stale);
    let cache = cache_of(entries, DialPolicy::Public);
    assert_eq!(cache.entries().len(), 256);
    assert!(!peers_of(&cache).contains(&stale_peer));
}

#[test]
fn a_file_over_a_lowered_cap_drops_the_oldest_success_and_then_the_most_failed() {
    // 257 entries in 33 groups of at most 8, all of one success time: one over
    // the cap of 256, and the entry with the most failed dials goes.
    let mut entries: Vec<CacheEntry> = (0..256_u32)
        .map(|index| {
            let group = u8::try_from(40 + index / 8).unwrap();
            let host = u8::try_from(index % 8 + 1).unwrap();
            entry(new_peer(), [group, 1, 0, host], 1_000, 0)
        })
        .collect();
    let failed = entry(new_peer(), [200, 1, 0, 1], 1_000, 9);
    let failed_peer = failed.peer_id;
    entries.push(failed);
    let cache = cache_of(entries, DialPolicy::Public);
    assert_eq!(cache.entries().len(), 256);
    assert!(!peers_of(&cache).contains(&failed_peer));
}
