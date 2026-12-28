// SPDX-License-Identifier: AGPL-3.0-only
//! What leaves a full table: one entry for a new source or peer, and none for one that has its
//! entry already.

use std::net::{IpAddr, Ipv4Addr};

use super::*;
use crate::connection_gate::PrefixLengths;

fn source(host: u16) -> Option<SourceKeys> {
    let [high, low] = host.to_be_bytes();
    let prefixes = PrefixLengths::new(32, 56).ok()?;
    Some(prefixes.keys_of_ip(IpAddr::V4(Ipv4Addr::new(203, 1, high, low))))
}

/// A full table, in which each source may have 1 000 bytes and has used `used`.
fn full_table(used: impl Fn(u16) -> u64, now: Instant) -> DailyBytes {
    let mut day = DailyBytes::new(u64::from(u32::MAX), 1000, now);
    for host in 0..4096 {
        assert_eq!(day.take(source(host), used(host), now), used(host));
    }
    assert_eq!(day.sources(), 4096);
    day
}

#[test]
fn a_source_of_the_full_table_drops_no_other_one() {
    let now = Instant::now();
    let mut day = full_table(|host| if host == 7 { 1 } else { 10 }, now);

    assert_eq!(day.take(source(8), 10, now), 10);

    assert_eq!(day.sources(), 4096);
    assert_eq!(day.take(source(7), 1000, now), 999, "it kept its entry");
}

#[test]
fn a_new_source_drops_one_of_those_that_used_the_same() {
    let now = Instant::now();
    let mut day = full_table(|_| 10, now);

    assert_eq!(day.take(source(5000), 10, now), 10);

    assert_eq!(day.sources(), 4096);
}

/// A full table, in which each peer may have 1 000 bytes and used 10, but `spared` only 9.
fn full_peers(now: Instant) -> (PeerShares, Vec<PeerId>, PeerId) {
    let mut shares = PeerShares::new(1000);
    let peers: Vec<PeerId> = (0..4096).map(|_| PeerId::random()).collect();
    let spared = peers[7];
    for peer in &peers {
        let used = if *peer == spared { 9 } else { 10 };
        shares.charge(*peer, used, now);
    }
    assert_eq!(shares.buckets.len(), 4096);
    (shares, peers, spared)
}

#[test]
fn a_new_peer_drops_the_one_that_used_the_fewest_bytes() {
    let now = Instant::now();
    let (mut shares, peers, spared) = full_peers(now);
    let new = PeerId::random();

    shares.charge(new, 600, now);

    assert_eq!(shares.buckets.len(), 4096);
    assert_eq!(shares.left(&new, now), 400);
    assert_eq!(shares.left(&spared, now), 1000, "it lost its entry");
    let kept = peers.iter().filter(|peer| shares.left(peer, now) == 990);
    assert_eq!(kept.count(), 4095);
}

#[test]
fn a_peer_of_the_full_table_drops_no_other_one() {
    let now = Instant::now();
    let (mut shares, peers, spared) = full_peers(now);

    shares.charge(peers[8], 10, now);

    assert_eq!(shares.left(&peers[8], now), 980);
    assert_eq!(shares.left(&spared, now), 991, "it kept its entry");
}
