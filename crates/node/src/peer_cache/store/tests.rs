// SPDX-License-Identifier: AGPL-3.0-only
//! The file adapter: a saved cache loads again byte for byte, a missing file is
//! an empty cache, and a save leaves no temporary file.

use libp2p::{Multiaddr, multiaddr::Protocol};
use pigeon_net::dial_filter::DialPolicy;

use crate::{
    identity::test_keypair,
    peer_cache::{CacheEntry, PeerCache, PeerCacheCap, encode_entries},
};

fn cache_with(count: u8) -> PeerCache {
    let mut entries: Vec<CacheEntry> = (1..=count)
        .map(|host| {
            let peer = test_keypair().public().to_peer_id();
            CacheEntry {
                peer_id: peer,
                addresses: vec![
                    Multiaddr::empty()
                        .with(Protocol::Ip4([40, host, 0, 1].into()))
                        .with(Protocol::Tcp(4001))
                        .with(Protocol::P2p(peer)),
                ],
                last_success_ms: u64::from(host),
                failed_dials: 0,
            }
        })
        .collect();
    entries.sort_by_key(|entry| entry.peer_id.to_bytes());
    PeerCache::decode(
        &encode_entries(&entries),
        PeerCacheCap::default(),
        DialPolicy::Public,
    )
    .unwrap()
}

#[test]
fn a_saved_cache_loads_again_byte_for_byte() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("peer-cache");
    let cache = cache_with(5);
    cache.save(&path).unwrap();
    let loaded = PeerCache::load(&path, PeerCacheCap::default(), DialPolicy::Public);
    assert_eq!(loaded.encode(), cache.encode());
    assert_eq!(loaded.entries().len(), 5);
}

#[test]
fn a_save_replaces_the_file_and_leaves_no_temporary_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("peer-cache");
    cache_with(5).save(&path).unwrap();
    let second = cache_with(2);
    second.save(&path).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), second.encode());
    let names: Vec<_> = std::fs::read_dir(directory.path())
        .unwrap()
        .map(|item| item.unwrap().file_name())
        .collect();
    assert_eq!(names, vec![std::ffi::OsString::from("peer-cache")]);
}

#[test]
fn a_missing_file_is_an_empty_cache() {
    let directory = tempfile::tempdir().unwrap();
    let cache = PeerCache::load(
        &directory.path().join("absent"),
        PeerCacheCap::default(),
        DialPolicy::Public,
    );
    assert!(cache.entries().is_empty());
}
