// SPDX-License-Identifier: AGPL-3.0-only
//! The three buckets of the intro limiter (ADR 0021 section 2.7).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_proto::mailbox_v1::IntroQueueKey;

use super::{
    limiter::IntroLimiter,
    limits::{IntroLimits, IntroSettings},
};
use crate::connection_gate::SourcePrefix;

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

const fn prefix(n: u32) -> SourcePrefix {
    SourcePrefix::V4(n)
}

fn queue(n: u8) -> IntroQueueKey {
    IntroQueueKey::new([n; 32])
}

fn start() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_000_000)
}

fn take(limiter: &mut IntroLimiter, who: SourcePrefix, target: u8, now: SystemTime) -> bool {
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
