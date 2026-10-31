// SPDX-License-Identifier: AGPL-3.0-only
//! Unit tests of the publish-rate buckets (ADR 0025 §2.6.1 step 6, §2.6.6; cases
//! A30, B6, B7 and the bound of ND5, where a new prefix at the cap is refused,
//! of the card PS-616). The clock is a number of milliseconds the test moves by
//! hand.

use super::rate::{PublishRate, PublishRateError, PublishRates};
use crate::connection_gate::SourcePrefix;

/// 10 per hour, burst 5: the defaults (ADR 0025 §2.6.6, LV2).
fn default_rate() -> PublishRate {
    PublishRate::new(10, 5).unwrap()
}

/// One token comes back every 360 000 ms at 10 per hour.
const ONE_TOKEN_MS: u64 = 360_000;

const START_MS: u64 = 1_800_000_000_000;

const PREFIX: SourcePrefix = SourcePrefix::V4(7);

fn rates(cap: usize) -> PublishRates {
    PublishRates::new(default_rate(), cap)
}

#[test]
fn a_prefix_publishes_a_burst_of_five_and_the_sixth_is_refused() {
    let mut rates = rates(16);
    for _ in 0..5 {
        assert!(rates.take(PREFIX, START_MS));
    }
    assert!(!rates.take(PREFIX, START_MS));
}

#[test]
fn another_prefix_has_its_own_burst() {
    let mut rates = rates(16);
    for _ in 0..5 {
        assert!(rates.take(PREFIX, START_MS));
    }
    assert!(!rates.take(PREFIX, START_MS));
    for _ in 0..5 {
        assert!(rates.take(SourcePrefix::V4(8), START_MS));
    }
}

#[test]
fn one_token_comes_back_after_exactly_one_refill_period() {
    // B6: 10 per hour is one token per 360 000 ms, no earlier.
    let mut rates = rates(16);
    for _ in 0..5 {
        assert!(rates.take(PREFIX, START_MS));
    }
    assert!(!rates.take(PREFIX, START_MS + ONE_TOKEN_MS - 1));
    assert!(rates.take(PREFIX, START_MS + ONE_TOKEN_MS));
    assert!(!rates.take(PREFIX, START_MS + ONE_TOKEN_MS));
    assert!(rates.take(PREFIX, START_MS + 2 * ONE_TOKEN_MS));
}

#[test]
fn a_refused_take_spends_and_delays_nothing() {
    let mut rates = rates(16);
    for _ in 0..5 {
        assert!(rates.take(PREFIX, START_MS));
    }
    for step in 0..1000 {
        assert!(!rates.take(PREFIX, START_MS + step));
    }
    assert!(rates.take(PREFIX, START_MS + ONE_TOKEN_MS));
}

#[test]
fn the_bucket_never_holds_more_than_the_burst() {
    // A day of idling does not buy more than the burst.
    let mut rates = rates(16);
    assert!(rates.take(PREFIX, START_MS));
    let a_day_later = START_MS + 24 * 3_600_000;
    for _ in 0..5 {
        assert!(rates.take(PREFIX, a_day_later));
    }
    assert!(!rates.take(PREFIX, a_day_later));
}

#[test]
fn the_highest_rate_and_burst_refill_one_token_a_minute() {
    let mut rates = PublishRates::new(PublishRate::new(60, 20).unwrap(), 16);
    for _ in 0..20 {
        assert!(rates.take(PREFIX, START_MS));
    }
    assert!(!rates.take(PREFIX, START_MS));
    assert!(!rates.take(PREFIX, START_MS + 59_999));
    assert!(rates.take(PREFIX, START_MS + 60_000));
}

#[test]
fn the_lowest_rate_and_burst_refill_one_token_an_hour() {
    let mut rates = PublishRates::new(PublishRate::new(1, 1).unwrap(), 16);
    assert!(rates.take(PREFIX, START_MS));
    assert!(!rates.take(PREFIX, START_MS + 3_599_999));
    assert!(rates.take(PREFIX, START_MS + 3_600_000));
}

#[test]
fn a_clock_that_steps_back_refills_nothing_and_does_not_rewind_the_bucket() {
    let mut rates = rates(16);
    for _ in 0..5 {
        assert!(rates.take(PREFIX, START_MS));
    }
    assert!(!rates.take(PREFIX, START_MS - ONE_TOKEN_MS));
    assert!(!rates.take(PREFIX, START_MS + ONE_TOKEN_MS - 1));
    assert!(rates.take(PREFIX, START_MS + ONE_TOKEN_MS));
}

#[test]
fn a_clock_at_the_end_of_time_does_not_overflow() {
    let mut rates = rates(16);
    assert!(rates.take(PREFIX, 0));
    assert!(rates.take(PREFIX, u64::MAX));
    for _ in 0..4 {
        assert!(rates.take(PREFIX, u64::MAX));
    }
    assert!(!rates.take(PREFIX, u64::MAX));
}

#[test]
fn a_bucket_that_is_full_again_is_dropped() {
    // B6: only a spent bucket is tracked; when it would be full, it is gone.
    let mut rates = rates(16);
    assert_eq!(rates.tracked(), 0);
    assert!(rates.take(PREFIX, START_MS));
    assert_eq!(rates.tracked(), 1);
    rates.sweep(START_MS + ONE_TOKEN_MS - 1);
    assert_eq!(rates.tracked(), 1, "one millisecond before it is full");
    rates.sweep(START_MS + ONE_TOKEN_MS);
    assert_eq!(rates.tracked(), 0);
    // A dropped bucket is the same as a full one.
    for _ in 0..5 {
        assert!(rates.take(PREFIX, START_MS + ONE_TOKEN_MS));
    }
    assert!(!rates.take(PREFIX, START_MS + ONE_TOKEN_MS));
}

#[test]
fn a_take_drops_the_buckets_that_are_full_again() {
    let mut rates = rates(16);
    assert!(rates.take(SourcePrefix::V4(1), START_MS));
    assert!(rates.take(SourcePrefix::V4(2), START_MS));
    assert_eq!(rates.tracked(), 2);
    assert!(rates.take(SourcePrefix::V4(3), START_MS + ONE_TOKEN_MS));
    // Prefixes 1 and 2 were full again; only prefix 3 is tracked.
    assert_eq!(rates.tracked(), 1);
}

#[test]
fn a_bucket_that_is_still_draining_is_kept() {
    let mut rates = rates(16);
    for _ in 0..3 {
        assert!(rates.take(PREFIX, START_MS));
    }
    rates.sweep(START_MS + ONE_TOKEN_MS);
    assert_eq!(rates.tracked(), 1, "three tokens spent, one came back");
    rates.sweep(START_MS + 3 * ONE_TOKEN_MS);
    assert_eq!(rates.tracked(), 0);
}

#[test]
fn the_tracked_buckets_never_exceed_the_cap_under_ten_thousand_rotating_prefixes() {
    // ND5: an attacker with a new IPv6 prefix for every request cannot grow the
    // map past the cap, and every prefix past the cap is refused.
    const CAP: usize = 512;
    let mut rates = rates(CAP);
    let mut admitted = 0;
    for prefix in 0..10_000_u64 {
        // One millisecond apart: far from refilling a bucket.
        let taken = rates.take(SourcePrefix::V6(u128::from(prefix)), START_MS + prefix);
        assert_eq!(taken, admitted < CAP);
        if taken {
            admitted += 1;
        }
        assert!(rates.tracked() <= CAP, "{} after {prefix}", rates.tracked());
    }
    assert_eq!(rates.tracked(), CAP);
}

#[test]
fn a_new_prefix_at_the_cap_is_refused() {
    // ND5: with room for two, a third prefix is refused and is not tracked.
    let mut rates = rates(2);
    assert!(rates.take(SourcePrefix::V4(1), START_MS));
    assert!(rates.take(SourcePrefix::V4(2), START_MS));
    assert!(!rates.take(SourcePrefix::V4(3), START_MS));
    assert_eq!(rates.tracked(), 2);
}

#[test]
fn an_existing_prefix_at_the_cap_is_still_counted() {
    let mut rates = rates(2);
    assert!(rates.take(SourcePrefix::V4(1), START_MS));
    assert!(rates.take(SourcePrefix::V4(2), START_MS));
    for _ in 0..4 {
        assert!(rates.take(SourcePrefix::V4(1), START_MS));
    }
    // Prefix 1 spent its burst and stays counted, although the map is full.
    assert!(!rates.take(SourcePrefix::V4(1), START_MS));
    assert_eq!(rates.tracked(), 2);
}

#[test]
fn rotating_more_prefixes_than_the_cap_does_not_reset_an_earlier_bucket() {
    // ND5: the prefixes past the cap are refused, so they cannot push out (and
    // reset) the bucket of an earlier prefix.
    let mut rates = rates(2);
    for _ in 0..5 {
        assert!(rates.take(SourcePrefix::V4(1), START_MS));
    }
    assert!(rates.take(SourcePrefix::V4(2), START_MS + 1));
    for prefix in 3..10 {
        assert!(!rates.take(SourcePrefix::V4(prefix), START_MS + 2));
    }
    // Prefix 1 is still empty: its next take at the same moment is refused.
    assert!(!rates.take(SourcePrefix::V4(1), START_MS + 3));
}

#[test]
fn an_expired_bucket_frees_room_at_the_cap() {
    // ND5: a bucket that holds the burst again is dropped, so a new prefix can
    // be admitted after it expires.
    let mut rates = rates(1);
    assert!(rates.take(SourcePrefix::V4(1), START_MS));
    assert!(!rates.take(SourcePrefix::V4(2), START_MS));
    // Prefix 1 spent one token of the burst of five, so it is full again after
    // one refill period, and not before.
    assert!(!rates.take(SourcePrefix::V4(2), START_MS + ONE_TOKEN_MS - 1));
    let full_again = START_MS + ONE_TOKEN_MS;
    assert!(rates.take(SourcePrefix::V4(2), full_again));
    assert_eq!(rates.tracked(), 1, "the expired bucket was pruned");
}

#[test]
fn a_cap_of_zero_is_read_as_one_so_a_spent_token_is_always_remembered() {
    let mut rates = PublishRates::new(default_rate(), 0);
    for _ in 0..5 {
        assert!(rates.take(PREFIX, START_MS));
    }
    assert!(!rates.take(PREFIX, START_MS));
    assert_eq!(rates.tracked(), 1);
}

// --- the settings (B7) ---

#[test]
fn the_hourly_rate_is_one_to_sixty() {
    assert_eq!(
        PublishRate::new(0, 1),
        Err(PublishRateError::PerHourOutOfRange)
    );
    assert!(PublishRate::new(1, 1).is_ok());
    assert!(PublishRate::new(60, 20).is_ok());
    assert_eq!(
        PublishRate::new(61, 20),
        Err(PublishRateError::PerHourOutOfRange)
    );
}

#[test]
fn the_burst_is_one_to_twenty() {
    assert_eq!(
        PublishRate::new(10, 0),
        Err(PublishRateError::BurstOutOfRange)
    );
    assert!(PublishRate::new(10, 1).is_ok());
    assert!(PublishRate::new(60, 20).is_ok());
    assert_eq!(
        PublishRate::new(60, 21),
        Err(PublishRateError::BurstOutOfRange)
    );
}

#[test]
fn the_burst_is_at_most_the_hourly_rate() {
    assert!(PublishRate::new(7, 7).is_ok());
    assert_eq!(
        PublishRate::new(7, 8),
        Err(PublishRateError::BurstAboveRate)
    );
    assert_eq!(
        PublishRate::new(1, 2),
        Err(PublishRateError::BurstAboveRate)
    );
}

#[test]
fn the_defaults_are_ten_per_hour_with_a_burst_of_five() {
    assert_eq!(PublishRate::default(), default_rate());
    assert_eq!(PublishRate::default().per_hour(), 10);
    assert_eq!(PublishRate::default().burst(), 5);
}
