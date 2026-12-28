// SPDX-License-Identifier: AGPL-3.0-only
//! The bytes of a day: the share of a source, the refill and the table.

use std::{
    net::{IpAddr, Ipv4Addr},
    time::{Duration, Instant},
};

use super::super::DailyBytes;
use crate::connection_gate::{PrefixLengths, SourceKeys, native_source};

const GIB: u64 = 1 << 30;
const HOUR: Duration = Duration::from_hours(1);
const ALL: u64 = u64::MAX;

/// The defaults: 10 GiB, and an eighth of them for a source.
fn day(now: Instant) -> DailyBytes {
    DailyBytes::new(10 * GIB, 10 * GIB / 8, now)
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "a source without an address is `None`"
)]
fn ipv4(host: u16) -> Option<SourceKeys> {
    let [high, low] = host.to_be_bytes();
    let prefixes = PrefixLengths::new(32, 56).expect("prefix lengths");
    Some(prefixes.keys_of_ip(IpAddr::V4(Ipv4Addr::new(203, 1, high, low))))
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "a source without an address is `None`"
)]
fn ipv6(site: u16, subnet: u16) -> Option<SourceKeys> {
    Some(native_source(0x2a01, 0xdb8, site, subnet))
}

#[test]
fn a_source_has_an_eighth_of_the_day_at_each_level() {
    let now = Instant::now();
    let share = 1_342_177_280;
    for site in [[ipv4(1), ipv4(1)], [ipv6(1, 1), ipv6(1, 2)], [None, None]] {
        let mut day = day(now);
        assert_eq!(day.take(site[0], 1000, now), 1000);
        assert!(day.has_any(site[1], now));
        assert_eq!(day.take(site[1], ALL, now), share - 1000);
        assert!(!day.has_any(site[1], now));
        assert_eq!(day.take(site[1], ALL, now), 0);
    }
    let mut day = day(now);
    let allocation = (0..8).map(|site| day.take(ipv6(site, 1), ALL, now));
    let allocation = allocation.fold(0, u64::saturating_add);
    assert_eq!(allocation, 4 * share, "one /32");
}

#[test]
fn all_sources_together_have_the_bytes_of_the_day() {
    let now = Instant::now();
    let mut day = day(now);
    let taken = (0..20).map(|host| day.take(ipv4(host), ALL, now));
    assert_eq!(taken.fold(0, u64::saturating_add), 10_737_418_240);
    assert!(!day.has_any(ipv4(99), now), "a source that took nothing");
}

#[test]
fn a_bucket_refills_evenly_in_24_hours_and_holds_no_more() {
    let start = Instant::now();
    let mut day = day(start);
    let share = 1_342_177_280;
    assert_eq!(day.take(ipv4(1), ALL, start), share);
    assert_eq!(day.take(ipv4(1), ALL, start + 6 * HOUR), share / 4);
    assert_eq!(day.take(ipv4(1), ALL, start + 30 * HOUR), share);
    assert_eq!(day.take(ipv4(1), ALL, start + 90 * HOUR), share);
}

#[test]
fn the_table_has_4096_sources_and_the_one_that_used_least_leaves() {
    let now = Instant::now();
    // A day that no test reaches, so only the entries of the sources count.
    let mut day = DailyBytes::new(u64::from(u32::MAX), 1000, now);
    for host in 0..4096 {
        let used = if host == 7 { 1 } else { 10 };
        assert_eq!(day.take(ipv4(host), used, now), used);
    }
    assert_eq!(day.sources(), 4096);

    assert_eq!(day.take(ipv4(5000), 10, now), 10);

    assert_eq!(day.sources(), 4096);
    // The one that left starts again; the others still have what they had used.
    assert_eq!(day.take(ipv4(8), ALL, now), 990);
    assert_eq!(day.take(ipv4(5000), ALL, now), 990);
    assert_eq!(day.take(ipv4(7), ALL, now), 1000);
}
