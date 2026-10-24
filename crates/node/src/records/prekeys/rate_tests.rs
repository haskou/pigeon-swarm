// SPDX-License-Identifier: AGPL-3.0-only
//! The rate at which one-time prekeys are handed out (ADR 0014 section 2.7,
//! user decision 2026-10-24): the limiter on its own, with an injected clock.

use std::time::{Duration, Instant};

use pigeon_crypto::device::DeviceId;

use super::PrekeyLimits;
use super::rate::{PrekeyRateLimiter, TargetDevice};
use crate::connection_gate::SourcePrefix;

fn target(account: u8, device: u8) -> TargetDevice {
    TargetDevice {
        account_id: [account; 32],
        device_id: DeviceId::new(device).unwrap(),
    }
}

fn prefix(number: u32) -> SourcePrefix {
    SourcePrefix::V4(number)
}

fn users_limiter() -> PrekeyRateLimiter {
    PrekeyRateLimiter::new(PrekeyLimits::new(10, 5, 200, 100).unwrap())
}

/// Hands out as many keys as the limiter allows to `requester` at `now`.
fn drain(
    limiter: &mut PrekeyRateLimiter,
    requester: SourcePrefix,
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
