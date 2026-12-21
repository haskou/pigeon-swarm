// SPDX-License-Identifier: AGPL-3.0-only
//! The file adapter: a saved cache loads again byte for byte, a missing file is
//! an empty cache, a save leaves no temporary file, and a refused file starts
//! the node with an empty cache and one log line that holds none of the file.

use std::{
    io,
    sync::{Arc, Mutex},
};

use libp2p::{Multiaddr, multiaddr::Protocol};
use pigeon_net::dial_filter::DialPolicy;
use tracing_subscriber::fmt::MakeWriter;

use crate::{
    identity::test_keypair,
    peer_cache::{CacheEntry, PeerCache, PeerCacheCap, encode_entries, max_file_bytes},
};

const CANARY: &[u8] = b"peer-cache-canary-7f3a";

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

#[test]
fn a_too_large_file_starts_empty_with_one_line_that_holds_no_content() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("peer-cache");
    let length = usize::try_from(max_file_bytes(PeerCacheCap::default()) + 1).unwrap();
    let content: Vec<u8> = CANARY.iter().copied().cycle().take(length).collect();
    std::fs::write(&path, content).unwrap();
    let (cache, log) =
        logged(|| PeerCache::load(&path, PeerCacheCap::default(), DialPolicy::Public));
    assert!(cache.entries().is_empty());
    assert_eq!(log.lines().count(), 1, "{log}");
    assert!(!log.contains(std::str::from_utf8(CANARY).unwrap()), "{log}");
}

#[test]
fn a_non_canonical_file_starts_empty_with_one_line_that_holds_no_content() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("peer-cache");
    let mut content = cache_with(3).encode();
    content.extend_from_slice(CANARY);
    std::fs::write(&path, content).unwrap();
    let (cache, log) =
        logged(|| PeerCache::load(&path, PeerCacheCap::default(), DialPolicy::Public));
    assert!(cache.entries().is_empty());
    assert_eq!(log.lines().count(), 1, "{log}");
    assert!(!log.contains(std::str::from_utf8(CANARY).unwrap()), "{log}");
}

#[test]
fn a_canonical_file_loads_without_a_log_line() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("peer-cache");
    std::fs::write(&path, cache_with(3).encode()).unwrap();
    let (cache, log) =
        logged(|| PeerCache::load(&path, PeerCacheCap::default(), DialPolicy::Public));
    assert_eq!(cache.entries().len(), 3);
    assert!(log.is_empty(), "{log}");
}

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Capture {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Everything `work` logs at any level, as text.
fn logged<T>(work: impl FnOnce() -> T) -> (T, String) {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let result = tracing::subscriber::with_default(subscriber, work);
    let text = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    (result, text)
}

#[test]
fn a_huge_file_is_refused_from_its_size_without_reading_it() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("peer-cache");
    let file = std::fs::File::create(&path).unwrap();
    // Sparse: 64 GiB of size and no data, so a reader that reads before it
    // checks the size runs out of memory instead of passing.
    file.set_len(64 << 30).unwrap();
    let (cache, log) =
        logged(|| PeerCache::load(&path, PeerCacheCap::default(), DialPolicy::Public));
    assert!(cache.entries().is_empty());
    assert_eq!(log.lines().count(), 1, "{log}");
}
