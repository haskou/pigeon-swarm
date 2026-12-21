// SPDX-License-Identifier: AGPL-3.0-only
//! The rate at which one-time prekeys are handed out (ADR 0014 section 2.7):
//! the limiter on its own, with an injected clock.

use std::time::{Duration, Instant};

use pigeon_crypto::device::DeviceId;

use super::PrekeyLimits;
use super::rate::{PrekeyRateLimiter, TargetDevice};
use crate::connection_gate::{SourceKeys, SourcePrefix, native_source};

fn target(account: u8, device: u8) -> TargetDevice {
    TargetDevice {
        account_id: [account; 32],
        device_id: DeviceId::new(device).unwrap(),
    }
}

fn prefix(number: u32) -> SourceKeys {
    SourceKeys::single_level(SourcePrefix::V4(number))
}

fn users_limiter() -> PrekeyRateLimiter {
    PrekeyRateLimiter::new(PrekeyLimits::new(10, 5, 200, 100).unwrap())
}

/// Hands out as many keys as the limiter allows to `requester` at `now`.
fn drain(
    limiter: &mut PrekeyRateLimiter,
    requester: SourceKeys,
    target: &TargetDevice,
    now: Instant,
) -> usize {
    let mut handed_out = 0;
    while limiter.allows(requester, target, now) {
        limiter.charge(requester, target, now);
        handed_out += 1;
        assert!(handed_out <= 1_000, "the limiter never stops");
    }
    handed_out
}

#[test]
fn a_new_requester_gets_the_burst_of_five_and_the_sixth_is_refused() {
    let mut limiter = users_limiter();
    let now = Instant::now();
    assert_eq!(drain(&mut limiter, prefix(1), &target(1, 1), now), 5);
}

#[test]
fn one_key_is_regained_after_360_seconds_and_not_a_millisecond_before() {
    let mut limiter = users_limiter();
    let start = Instant::now();
    let (requester, device) = (prefix(1), target(1, 1));
    drain(&mut limiter, requester, &device, start);
    let almost = start + Duration::from_millis(359_999);
    assert!(!limiter.allows(requester, &device, almost));
    let exactly = start + Duration::from_secs(360);
    assert!(limiter.allows(requester, &device, exactly));
    limiter.charge(requester, &device, exactly);
    assert!(!limiter.allows(requester, &device, exactly));
}

#[test]
fn the_rate_is_ten_keys_per_hour_after_the_burst() {
    let mut limiter = users_limiter();
    let start = Instant::now();
    let (requester, device) = (prefix(1), target(1, 1));
    let mut total = drain(&mut limiter, requester, &device, start);
    // Asking every 36 seconds for a whole hour.
    for step in 1..=100 {
        total += drain(
            &mut limiter,
            requester,
            &device,
            start + Duration::from_secs(step * 36),
        );
    }
    // Burst 5 plus one key per 360 s over 3 600 s.
    assert_eq!(total, 15);
}

#[test]
fn a_bucket_never_holds_more_than_the_burst() {
    let mut limiter = users_limiter();
    let start = Instant::now();
    drain(&mut limiter, prefix(1), &target(1, 1), start);
    let much_later = start + Duration::from_hours(24);
    assert_eq!(drain(&mut limiter, prefix(1), &target(1, 1), much_later), 5);
}

#[test]
fn another_requester_and_another_device_have_buckets_of_their_own() {
    let mut limiter = users_limiter();
    let now = Instant::now();
    assert_eq!(drain(&mut limiter, prefix(1), &target(1, 1), now), 5);
    assert_eq!(drain(&mut limiter, prefix(2), &target(1, 1), now), 5);
    assert_eq!(drain(&mut limiter, prefix(1), &target(1, 2), now), 5);
}

#[test]
fn allows_charges_nothing() {
    let limiter = users_limiter();
    let now = Instant::now();
    for _ in 0..100 {
        assert!(limiter.allows(prefix(1), &target(1, 1), now));
    }
    assert_eq!(limiter.entries(), (0, 0));
}

#[test]
fn the_target_allows_two_hundred_keys_in_an_hour_whoever_asks() {
    let mut limiter = users_limiter();
    let now = Instant::now();
    let device = target(1, 1);
    let mut total = 0;
    for requester in 0..41 {
        total += drain(&mut limiter, prefix(requester), &device, now);
    }
    // 40 requesters at their burst of 5 reach 200; the 41st gets none.
    assert_eq!(total, 200);
    assert!(!limiter.allows(prefix(1_000), &device, now));
    // Another device is not affected.
    assert!(limiter.allows(prefix(1_000), &target(1, 2), now));
}

#[test]
fn the_target_window_slides_and_frees_a_key_when_the_oldest_leaves_it() {
    let mut limiter = PrekeyRateLimiter::new(PrekeyLimits::new(10, 5, 10, 100).unwrap());
    let start = Instant::now();
    let device = target(1, 1);
    for requester in 0..2 {
        drain(&mut limiter, prefix(requester), &device, start);
    }
    assert!(!limiter.allows(prefix(9), &device, start + Duration::from_secs(3_599)));
    assert!(limiter.allows(prefix(9), &device, start + Duration::from_secs(3_600)));
}

#[test]
fn a_requester_over_its_own_limit_does_not_use_up_the_targets_budget() {
    let mut limiter = users_limiter();
    let now = Instant::now();
    let device = target(1, 1);
    assert_eq!(drain(&mut limiter, prefix(0), &device, now), 5);
    // Twenty more attempts of the same requester: refused by `allows`, so a
    // caller never charges them.
    for _ in 0..20 {
        assert!(!limiter.allows(prefix(0), &device, now));
    }
    let others: usize = (1..40)
        .map(|requester| drain(&mut limiter, prefix(requester), &device, now))
        .sum();
    assert_eq!(others, 195);
    assert!(!limiter.allows(prefix(40), &device, now));
}

#[test]
fn state_is_dropped_once_buckets_are_full_and_windows_are_old() {
    let mut limiter = users_limiter();
    let start = Instant::now();
    for requester in 0..100 {
        limiter.charge(prefix(requester), &target(1, 1), start);
    }
    assert_eq!(limiter.entries(), (100, 1));
    // One key is regained after 360 s: all buckets are full again by then, and
    // the window is an hour old. The next charge sweeps them.
    let later = start + Duration::from_secs(3_601);
    limiter.charge(prefix(0), &target(2, 2), later);
    assert_eq!(limiter.entries(), (1, 1));
}

#[test]
fn a_clock_that_goes_backwards_gains_nothing() {
    let mut limiter = users_limiter();
    let start = Instant::now() + Duration::from_secs(1_000);
    drain(&mut limiter, prefix(1), &target(1, 1), start);
    assert!(!limiter.allows(
        prefix(1),
        &target(1, 1),
        start.checked_sub(Duration::from_secs(500)).unwrap()
    ));
}

// The levels of a native IPv6 requester (ADR 0014 section 2.7, ADR 0021 section 2.0).

/// The requester `2001:db8+allocation:<site>:<subnet>00::1` at the defaults of the node.
fn native(allocation: u16, site: u16, subnet: u16) -> SourceKeys {
    native_source(0x2001, 0xdb8 + allocation, site, subnet)
}

/// How many keys `requesters` are handed out for `device` at `now`, each draining in turn.
fn handed_out(
    limiter: &mut PrekeyRateLimiter,
    requesters: &[SourceKeys],
    device: &TargetDevice,
    now: Instant,
) -> usize {
    requesters
        .iter()
        .map(|requester| drain(limiter, *requester, device, now))
        .sum()
}

#[test]
fn forty_base_prefixes_of_one_site_are_handed_one_site_share_of_keys() {
    let mut limiter = users_limiter();
    let (now, device) = (Instant::now(), target(1, 1));
    let one_site: Vec<_> = (0..40).map(|subnet| native(0, 1, subnet)).collect();
    // Each /56 would be handed 5; the /48 holds the burst of 5 for all of them.
    assert_eq!(handed_out(&mut limiter, &one_site, &device, now), 5);
    assert_eq!(
        drain(&mut limiter, native(0, 2, 0), &device, now),
        5,
        "another /48"
    );
}

#[test]
fn forty_sites_of_one_allocation_are_handed_min_four_times_the_burst_and_the_range() {
    let mut limiter = users_limiter();
    let (now, device) = (Instant::now(), target(1, 1));
    let one_allocation: Vec<_> = (0..40).map(|site| native(0, site, 0)).collect();
    // The /32 holds min(4 x 5, 20) = 20 keys of one device; every /48 would take 5.
    assert_eq!(handed_out(&mut limiter, &one_allocation, &device, now), 20);
    assert_eq!(
        drain(&mut limiter, native(1, 0, 0), &device, now),
        5,
        "another /32"
    );
}

#[test]
fn the_allocation_refills_four_times_as_fast_as_the_base() {
    let mut limiter = users_limiter();
    let (now, device) = (Instant::now(), target(1, 1));
    let one_allocation: Vec<_> = (0..40).map(|site| native(0, site, 0)).collect();
    assert_eq!(handed_out(&mut limiter, &one_allocation, &device, now), 20);
    // 40 an hour at the /32: one key every 90 s, not every 360 s.
    let fresh = native(0, 41, 0);
    assert!(!limiter.allows(fresh, &device, now + Duration::from_secs(89)));
    assert!(limiter.allows(fresh, &device, now + Duration::from_secs(90)));
}

#[test]
fn a_refusal_at_a_coarse_level_charges_no_level() {
    let mut limiter = users_limiter();
    let (now, device) = (Instant::now(), target(1, 1));
    let one_site: Vec<_> = (0..8).map(|subnet| native(0, 1, subnet)).collect();
    assert_eq!(handed_out(&mut limiter, &one_site, &device, now), 5);
    // `allows` charged nothing for the three refused /56 prefixes: the /32 paid 5, 15 are left.
    let other_sites: Vec<_> = (2..30).map(|site| native(0, site, 0)).collect();
    assert_eq!(handed_out(&mut limiter, &other_sites, &device, now), 15);
    // Three sites drained 5 each: one entry each at the base and site levels, one at the /32.
    assert_eq!(
        limiter.level_entries(),
        [4, 4, 1],
        "no refused key has an entry"
    );
}

#[test]
fn every_level_starts_a_restart_with_a_full_bucket_and_an_empty_table() {
    let (now, device) = (Instant::now(), target(1, 1));
    let drains: [(&str, Vec<SourceKeys>); 3] = [
        ("base", vec![native(0, 1, 0)]),
        ("site", (0..5).map(|subnet| native(0, 1, subnet)).collect()),
        (
            "allocation",
            (0..20).map(|site| native(0, site, 0)).collect(),
        ),
    ];
    for (level, requesters) in drains {
        let mut limiter = users_limiter();
        let total = handed_out(&mut limiter, &requesters, &device, now);
        assert!(
            !limiter.allows(requesters[0], &device, now),
            "{level} is drained"
        );
        let mut restarted = users_limiter();
        assert_eq!(restarted.level_entries(), [0, 0, 0], "{level}");
        assert_eq!(
            handed_out(&mut restarted, &requesters, &device, now),
            total,
            "{level} again"
        );
    }
}

#[test]
fn a_bucket_that_is_full_again_is_dropped_at_its_own_level() {
    let mut limiter = users_limiter();
    let (now, device) = (Instant::now(), target(1, 1));
    limiter.charge(native(0, 1, 0), &device, now);
    assert_eq!(limiter.level_entries(), [1, 1, 1]);
    // One key short: the /32 (40 an hour) is full again after 90 s, the other two after 360 s.
    limiter.charge(native(1, 1, 0), &device, now + Duration::from_secs(100));
    assert_eq!(limiter.level_entries(), [2, 2, 1]);
    limiter.charge(native(2, 1, 0), &device, now + Duration::from_secs(10_000));
    assert_eq!(limiter.level_entries(), [1, 1, 1]);
}

#[test]
fn no_group_table_holds_more_entries_than_the_base_table() {
    let mut limiter = users_limiter();
    let now = Instant::now();
    for index in 0..60_u8 {
        let requester = native(u16::from(index % 3), u16::from(index % 7), u16::from(index));
        limiter.charge(requester, &target(index % 5, 1), now);
        let [base, site, allocation] = limiter.level_entries();
        assert!(
            allocation <= site && site <= base,
            "{index}: {base} {site} {allocation}"
        );
    }
}

#[test]
fn the_rates_at_each_level_are_in_order_and_within_the_range_for_the_ends_of_both_ranges() {
    use super::limits::{REQUESTER_BURST_RANGE, REQUESTER_PER_HOUR_RANGE};
    for burst in [1, 2, 5, 6, *REQUESTER_BURST_RANGE.end()] {
        for per_hour in [1, 10, 16, *REQUESTER_PER_HOUR_RANGE.end()] {
            let Ok(limits) = PrekeyLimits::new(per_hour, burst, 1_000, 100) else {
                continue; // a burst above the hourly rate is refused
            };
            let [base, site, allocation] = super::rate::rates_for_tests(&limits);
            assert_eq!(base, site);
            assert_eq!(
                allocation.0,
                u64::from((4 * burst).min(*REQUESTER_BURST_RANGE.end()))
            );
            assert_eq!(
                allocation.1,
                u64::from((4 * per_hour).min(*REQUESTER_PER_HOUR_RANGE.end()))
            );
        }
    }
}
