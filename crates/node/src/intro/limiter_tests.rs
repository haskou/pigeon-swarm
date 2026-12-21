// SPDX-License-Identifier: AGPL-3.0-only
//! The three buckets of the intro limiter (ADR 0021 section 2.7).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_proto::mailbox_v1::IntroQueueKey;

use super::{
    limiter::IntroLimiter,
    limits::{IntroLimits, IntroSettings},
};
use crate::connection_gate::{SourceKeys, SourcePrefix, native_source};

fn limiter() -> IntroLimiter {
    let limits = IntroLimits::new(IntroSettings {
        budget_bytes: 64 * 1024 * 1024,
        linking_reserve_bytes: 4 * 1024 * 1024,
        max_blobs_per_queue: 100,
        prefix_queue_divisor: 4,
        expiry_days: 30,
        requester_per_hour: 10,
        requester_burst: 5,
        target_per_hour: 200,
        prefix_per_hour: 100,
        prefix_burst: 20,
    })
    .unwrap();
    IntroLimiter::new(&limits.rates())
}

const fn prefix(n: u32) -> SourceKeys {
    SourceKeys::single_level(SourcePrefix::V4(n))
}

fn queue(n: u8) -> IntroQueueKey {
    IntroQueueKey::new([n; 32])
}

fn start() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_000_000)
}

fn take(limiter: &mut IntroLimiter, who: SourceKeys, target: u8, now: SystemTime) -> bool {
    let allowed = limiter.allows(who, &queue(target), now);
    if allowed {
        limiter.charge(who, &queue(target), now);
    }
    allowed
}

#[test]
fn a_requester_gets_a_burst_of_five_for_one_target_and_no_sixth() {
    let mut limiter = limiter();
    let now = start();
    for _ in 0..5 {
        assert!(take(&mut limiter, prefix(1), 1, now));
    }
    assert!(!take(&mut limiter, prefix(1), 1, now));
}

#[test]
fn the_requester_bucket_refills_at_ten_an_hour() {
    let mut limiter = limiter();
    let now = start();
    for _ in 0..5 {
        assert!(take(&mut limiter, prefix(1), 1, now));
    }
    // One ticket every 360 s.
    assert!(!take(
        &mut limiter,
        prefix(1),
        1,
        now + Duration::from_secs(359)
    ));
    assert!(take(
        &mut limiter,
        prefix(1),
        1,
        now + Duration::from_secs(360)
    ));
    assert!(!take(
        &mut limiter,
        prefix(1),
        1,
        now + Duration::from_secs(361)
    ));
}

#[test]
fn another_requester_is_not_affected_by_an_exhausted_one() {
    let mut limiter = limiter();
    let now = start();
    for _ in 0..5 {
        assert!(take(&mut limiter, prefix(1), 1, now));
    }
    assert!(take(&mut limiter, prefix(2), 1, now));
}

#[test]
fn a_target_takes_200_tickets_an_hour_over_all_requesters() {
    let mut limiter = limiter();
    let now = start();
    // 40 requesters x 5 each = 200 (40 prefixes stay under their own limits).
    for who in 0..40 {
        for _ in 0..5 {
            assert!(take(&mut limiter, prefix(who), 1, now));
        }
    }
    assert!(!take(&mut limiter, prefix(1000), 1, now));
    // The window slides: an hour later the target admits again.
    assert!(take(
        &mut limiter,
        prefix(1000),
        1,
        now + Duration::from_secs(3_601)
    ));
}

#[test]
fn a_prefix_takes_a_burst_of_20_over_all_targets() {
    let mut limiter = limiter();
    let now = start();
    for target in 0..20 {
        assert!(take(&mut limiter, prefix(1), target, now));
    }
    assert!(!take(&mut limiter, prefix(1), 20, now));
    assert!(take(&mut limiter, prefix(2), 20, now));
}

#[test]
fn a_prefix_refills_at_100_an_hour() {
    let mut limiter = limiter();
    let now = start();
    for target in 0..20 {
        assert!(take(&mut limiter, prefix(1), target, now));
    }
    // One ticket every 36 s.
    assert!(!take(
        &mut limiter,
        prefix(1),
        30,
        now + Duration::from_secs(35)
    ));
    assert!(take(
        &mut limiter,
        prefix(1),
        30,
        now + Duration::from_secs(36)
    ));
}

#[test]
fn a_refused_request_charges_no_bucket() {
    let mut limiter = limiter();
    let now = start();
    for _ in 0..5 {
        assert!(take(&mut limiter, prefix(1), 1, now));
    }
    // Refused by the requester bucket for target 1: the prefix bucket of
    // prefix 1 must still hold 15 tickets for other targets.
    for _ in 0..50 {
        assert!(!take(&mut limiter, prefix(1), 1, now));
    }
    for target in 2..17 {
        assert!(take(&mut limiter, prefix(1), target, now));
    }
}

#[test]
fn a_clock_that_goes_backwards_refills_nothing() {
    let mut limiter = limiter();
    let now = start();
    for _ in 0..5 {
        assert!(take(&mut limiter, prefix(1), 1, now));
    }
    assert!(!take(
        &mut limiter,
        prefix(1),
        1,
        now - Duration::from_secs(10_000)
    ));
}

#[test]
fn idle_entries_are_dropped() {
    let mut limiter = limiter();
    let now = start();
    assert!(take(&mut limiter, prefix(1), 1, now));
    assert_eq!(limiter.entries(), 3);
    // A charge two hours later sweeps the full buckets and the empty window.
    assert!(take(
        &mut limiter,
        prefix(2),
        2,
        now + Duration::from_secs(7_200)
    ));
    assert_eq!(limiter.entries(), 3);
}

// The levels of a native IPv6 requester (ADR 0021 sections 2.0 and 2.7.1).

/// The requester `2001:db8+allocation:<site>:<subnet>00::1` at the defaults of the node.
fn native(allocation: u16, site: u16, subnet: u16) -> SourceKeys {
    native_source(0x2001, 0xdb8 + allocation, site, subnet)
}

/// How many of `requests` (a requester and a target) the limiter serves at `now`, in order.
fn served(limiter: &mut IntroLimiter, requests: &[(SourceKeys, u8)], now: SystemTime) -> usize {
    requests
        .iter()
        .filter(|(who, target)| take(limiter, *who, *target, now))
        .count()
}

#[test]
fn forty_base_prefixes_of_one_site_get_one_site_share_of_tickets_for_a_target() {
    let mut limiter = limiter();
    let now = start();
    // Each /56 asks for the same target five times: the /48 holds the burst of 5, not 40 x 5.
    let requests: Vec<_> = (0..40)
        .flat_map(|subnet| vec![(native(0, 1, subnet), 1); 5])
        .collect();
    assert_eq!(served(&mut limiter, &requests, now), 5);
    assert!(take(&mut limiter, native(0, 2, 0), 1, now), "another /48");
}

#[test]
fn forty_base_prefixes_of_one_site_get_one_site_share_of_tickets_over_all_targets() {
    let mut limiter = limiter();
    let now = start();
    // One ticket each for 40 different targets: the per-prefix bucket of the /48 holds 20.
    let requests: Vec<_> = (0..40_u8)
        .map(|index| (native(0, 1, u16::from(index)), index))
        .collect();
    assert_eq!(served(&mut limiter, &requests, now), 20);
    assert!(take(&mut limiter, native(0, 2, 0), 50, now), "another /48");
}

#[test]
fn forty_sites_of_one_allocation_get_min_four_times_the_burst_and_the_range_for_a_target() {
    let mut limiter = limiter();
    let now = start();
    // The /32 holds min(4 x 5, 20) = 20 tickets for one target; every /48 has its own 5.
    let requests: Vec<_> = (0..40).map(|site| (native(0, site, 0), 1)).collect();
    assert_eq!(served(&mut limiter, &requests, now), 20);
    assert!(take(&mut limiter, native(1, 0, 0), 1, now), "another /32");
}

#[test]
fn a_hundred_sites_of_one_allocation_get_four_times_the_prefix_burst_over_all_targets() {
    let mut limiter = limiter();
    let now = start();
    // The /32 holds min(4 x 20, 100) = 80 tickets over all targets.
    let requests: Vec<_> = (0..100_u8)
        .map(|index| (native(0, u16::from(index), 0), index))
        .collect();
    assert_eq!(served(&mut limiter, &requests, now), 80);
}

#[test]
fn the_allocation_buckets_refill_four_times_as_fast_as_the_base() {
    let mut limiter = limiter();
    let now = start();
    let requests: Vec<_> = (0..40).map(|site| (native(0, site, 0), 1)).collect();
    assert_eq!(served(&mut limiter, &requests, now), 20);
    // 40 an hour at the /32: one ticket every 90 s, not every 360 s.
    let fresh = native(0, 41, 0);
    assert!(!take(&mut limiter, fresh, 1, now + Duration::from_secs(89)));
    assert!(take(&mut limiter, fresh, 1, now + Duration::from_secs(90)));
}

#[test]
fn a_refusal_at_a_coarse_level_charges_no_level() {
    let mut limiter = limiter();
    let now = start();
    let one_site: Vec<_> = (0..8).map(|subnet| (native(0, 1, subnet), 1)).collect();
    assert_eq!(served(&mut limiter, &one_site, now), 5);
    // Three refused requests charged nothing: the /32 paid 5 of its 20, so 15 more sites fit.
    let other_sites: Vec<_> = (2..30).map(|site| (native(0, site, 0), 1)).collect();
    assert_eq!(served(&mut limiter, &other_sites, now), 15);
}

#[test]
fn every_level_starts_a_restart_with_a_full_bucket_and_an_empty_table() {
    let now = start();
    let drains: [(&str, Vec<(SourceKeys, u8)>); 3] = [
        ("base", vec![(native(0, 1, 0), 1); 5]),
        (
            "site",
            (0..5).map(|subnet| (native(0, 1, subnet), 1)).collect(),
        ),
        (
            "allocation",
            (0..20).map(|site| (native(0, site, 0), 1)).collect(),
        ),
    ];
    for (level, requests) in drains {
        let mut limiter = limiter();
        assert_eq!(
            served(&mut limiter, &requests, now),
            requests.len(),
            "{level}"
        );
        assert!(
            !take(&mut limiter, requests[0].0, 1, now),
            "{level} is drained"
        );
        let mut restarted = self::limiter();
        assert_eq!(restarted.level_entries(), [0, 0, 0], "{level}");
        assert_eq!(
            served(&mut restarted, &requests, now),
            requests.len(),
            "{level} again"
        );
    }
}

#[test]
fn a_bucket_that_is_full_again_is_dropped_at_its_own_level() {
    let mut limiter = limiter();
    let now = start();
    assert!(take(&mut limiter, native(0, 1, 0), 1, now));
    assert_eq!(
        limiter.level_entries(),
        [2, 2, 2],
        "requester and prefix bucket per level"
    );
    // After 100 s the prefix buckets (100 an hour: 36 s) and the /32 requester bucket (90 s)
    // are full again; the base and /48 requester buckets (360 s) are not.
    let later = now + Duration::from_secs(100);
    assert!(take(&mut limiter, native(1, 1, 0), 1, later));
    assert_eq!(limiter.level_entries(), [3, 3, 2]);
    let much_later = now + Duration::from_secs(10_000);
    assert!(take(&mut limiter, native(2, 1, 0), 1, much_later));
    assert_eq!(limiter.level_entries(), [2, 2, 2]);
}

#[test]
fn no_group_table_holds_more_entries_than_the_base_table() {
    let mut limiter = limiter();
    let now = start();
    for index in 0..60_u8 {
        take(
            &mut limiter,
            native(u16::from(index % 3), u16::from(index % 7), u16::from(index)),
            index % 5,
            now,
        );
        let [base, site, allocation] = limiter.level_entries();
        assert!(
            allocation <= site && site <= base,
            "{index}: {base} {site} {allocation}"
        );
    }
}

#[test]
fn the_shape_at_each_level_is_in_order_and_within_the_range_for_the_ends_of_every_range() {
    use super::limits::{
        PREFIX_BURST_RANGE, PREFIX_PER_HOUR_RANGE, REQUESTER_BURST_RANGE, REQUESTER_PER_HOUR_RANGE,
    };
    for (burst_range, per_hour_range) in [
        (REQUESTER_BURST_RANGE, REQUESTER_PER_HOUR_RANGE),
        (PREFIX_BURST_RANGE, PREFIX_PER_HOUR_RANGE),
    ] {
        let (burst_end, per_hour_end) = (*burst_range.end(), *per_hour_range.end());
        for burst in [1, 2, burst_end / 4, burst_end / 4 + 1, burst_end] {
            for per_hour in [1, 7, per_hour_end / 4 + 1, per_hour_end] {
                let [base, site, allocation] =
                    super::limiter::shapes_for_tests(burst, burst_end, per_hour, per_hour_end);
                assert_eq!(base, site);
                assert_eq!(allocation.0, u64::from((4 * burst).min(burst_end)));
                assert_eq!(allocation.1, u64::from((4 * per_hour).min(per_hour_end)));
            }
        }
    }
}
