// SPDX-License-Identifier: AGPL-3.0-only
//! Unit tests of the publish-rate buckets (ADR 0025 §2.6.1 step 6, §2.6.6, cases
//! A30, B6, B7 and the bound of ND5, where a new prefix at the cap is refused).
//! The clock is a number of milliseconds the test moves by hand.

use super::rate::{PublishRate, PublishRateError, PublishRates};
use crate::connection_gate::{Level, SourceKeys, SourcePrefix, native_source};

/// 10 per hour, burst 5: the defaults (ADR 0025 §2.6.6, LV2).
fn default_rate() -> PublishRate {
    PublishRate::new(10, 5).unwrap()
}

/// One token comes back every 360 000 ms at 10 per hour.
const ONE_TOKEN_MS: u64 = 360_000;

const START_MS: u64 = 1_800_000_000_000;

const PREFIX: SourceKeys = SourceKeys::single_level(SourcePrefix::V4(7));

/// A source that counts at its base prefix alone.
fn key(prefix: SourcePrefix) -> SourceKeys {
    SourceKeys::single_level(prefix)
}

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
        assert!(rates.take(key(SourcePrefix::V4(8)), START_MS));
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
    assert!(rates.take(key(SourcePrefix::V4(1)), START_MS));
    assert!(rates.take(key(SourcePrefix::V4(2)), START_MS));
    assert_eq!(rates.tracked(), 2);
    assert!(rates.take(key(SourcePrefix::V4(3)), START_MS + ONE_TOKEN_MS));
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
        let taken = rates.take(key(SourcePrefix::V6(u128::from(prefix))), START_MS + prefix);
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
    assert!(rates.take(key(SourcePrefix::V4(1)), START_MS));
    assert!(rates.take(key(SourcePrefix::V4(2)), START_MS));
    assert!(!rates.take(key(SourcePrefix::V4(3)), START_MS));
    assert_eq!(rates.tracked(), 2);
}

#[test]
fn an_existing_prefix_at_the_cap_is_still_counted() {
    let mut rates = rates(2);
    assert!(rates.take(key(SourcePrefix::V4(1)), START_MS));
    assert!(rates.take(key(SourcePrefix::V4(2)), START_MS));
    for _ in 0..4 {
        assert!(rates.take(key(SourcePrefix::V4(1)), START_MS));
    }
    // Prefix 1 spent its burst and stays counted, although the map is full.
    assert!(!rates.take(key(SourcePrefix::V4(1)), START_MS));
    assert_eq!(rates.tracked(), 2);
}

#[test]
fn rotating_more_prefixes_than_the_cap_does_not_reset_an_earlier_bucket() {
    // ND5: the prefixes past the cap are refused, so they cannot push out (and
    // reset) the bucket of an earlier prefix.
    let mut rates = rates(2);
    for _ in 0..5 {
        assert!(rates.take(key(SourcePrefix::V4(1)), START_MS));
    }
    assert!(rates.take(key(SourcePrefix::V4(2)), START_MS + 1));
    for prefix in 3..10 {
        assert!(!rates.take(key(SourcePrefix::V4(prefix)), START_MS + 2));
    }
    // Prefix 1 is still empty: its next take at the same moment is refused.
    assert!(!rates.take(key(SourcePrefix::V4(1)), START_MS + 3));
}

#[test]
fn an_expired_bucket_frees_room_at_the_cap() {
    // ND5: a bucket that holds the burst again is dropped, so a new prefix can
    // be admitted after it expires.
    let mut rates = rates(1);
    assert!(rates.take(key(SourcePrefix::V4(1)), START_MS));
    assert!(!rates.take(key(SourcePrefix::V4(2)), START_MS));
    // Prefix 1 spent one token of the burst of five, so it is full again after
    // one refill period, and not before.
    assert!(!rates.take(key(SourcePrefix::V4(2)), START_MS + ONE_TOKEN_MS - 1));
    let full_again = START_MS + ONE_TOKEN_MS;
    assert!(rates.take(key(SourcePrefix::V4(2)), full_again));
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

// The levels of a native IPv6 source (ADR 0025 section 2.6.6, ADR 0021 section 2.0).

/// The native source `2001:db8:<site>:<subnet>00::1`, cut at `ipv6_bits` of base prefix.
fn source_at(ipv6_bits: u8, allocation: u16, site: u16, subnet: u16) -> SourceKeys {
    let address =
        std::net::Ipv6Addr::new(0x2001, 0xdb8 + allocation, site, subnet << 8, 0, 0, 0, 1);
    crate::connection_gate::PrefixLengths::new(32, ipv6_bits)
        .unwrap()
        .keys_of_ip(std::net::IpAddr::V6(address))
}

/// How many of `sources` get a token at `START_MS`, in order.
fn taken(rates: &mut PublishRates, sources: &[SourceKeys]) -> usize {
    sources
        .iter()
        .filter(|source| rates.take(**source, START_MS))
        .count()
}

#[test]
fn forty_base_prefixes_of_one_site_drain_one_site_share_and_another_site_is_served() {
    let mut rates = rates(1_000);
    let one_site: Vec<_> = (0..40)
        .map(|subnet| native_source(1, 1, 1, subnet))
        .collect();
    // The /48 holds the base burst of 5, however the 40 /56 prefixes rotate.
    assert_eq!(taken(&mut rates, &one_site), 5);
    assert!(rates.take(native_source(1, 1, 2, 0), START_MS));
}

#[test]
fn the_allocation_cap_is_four_times_the_site_cap_and_is_what_forty_sites_drain() {
    let mut rates = rates(1_000);
    let one_allocation: Vec<_> = (0..40).map(|site| native_source(1, 1, site, 0)).collect();
    // The /32 holds min(4 x 5, 20) = 20 of the 40 sites, not the 40 that the /48 caps allow.
    assert_eq!(taken(&mut rates, &one_allocation), 20);
    assert!(
        rates.take(native_source(1, 2, 0, 0), START_MS),
        "another /32"
    );
}

#[test]
fn the_allocation_refills_four_times_as_fast_as_the_base() {
    let mut rates = rates(1_000);
    let sources: Vec<_> = (0..40).map(|site| native_source(1, 1, site, 0)).collect();
    assert_eq!(taken(&mut rates, &sources), 20);
    // 40 an hour at the /32: one token after 90 000 ms, not after the 360 000 ms of the base.
    let fresh = native_source(1, 1, 41, 0);
    assert!(!rates.take(fresh, START_MS + 89_999));
    assert!(rates.take(fresh, START_MS + 90_000));
    assert!(!rates.take(native_source(1, 1, 42, 0), START_MS + 90_000));
}

#[test]
fn a_refusal_at_a_coarse_level_takes_a_token_at_no_level() {
    let mut rates = rates(1_000);
    let one_site: Vec<_> = (0..6)
        .map(|subnet| native_source(1, 1, 1, subnet))
        .collect();
    assert_eq!(taken(&mut rates, &one_site), 5);
    // The sixth /56 is refused by its /48: no bucket was made for it, and the /32 lost
    // five tokens, not six: 15 more sites of the /32 are served and the 16th is not.
    assert_eq!(rates.tracked_at_levels(), [5, 1, 1]);
    let other_sites: Vec<_> = (2..20).map(|site| native_source(1, 1, site, 0)).collect();
    assert_eq!(taken(&mut rates, &other_sites), 15);
}

#[test]
fn every_level_starts_a_restart_with_a_full_bucket_and_an_empty_table() {
    // One drained source per level: the base, the /48 and the /32.
    let cases: [(&str, Vec<SourceKeys>); 3] = [
        ("base", vec![native_source(1, 1, 1, 0); 5]),
        (
            "site",
            (0..5)
                .map(|subnet| native_source(1, 1, 1, subnet))
                .collect(),
        ),
        (
            "allocation",
            (0..20).map(|site| native_source(1, 1, site, 0)).collect(),
        ),
    ];
    for (level, sources) in cases {
        let mut rates = rates(1_000);
        assert_eq!(taken(&mut rates, &sources), sources.len(), "{level}");
        assert!(!rates.take(sources[0], START_MS), "{level} is drained");
        let mut restarted = self::rates(1_000);
        assert_eq!(restarted.tracked_at_levels(), [0, 0, 0], "{level}");
        assert_eq!(
            taken(&mut restarted, &sources),
            sources.len(),
            "{level} again"
        );
    }
}

#[test]
fn a_bucket_that_is_full_again_is_dropped_at_its_own_level() {
    let mut rates = rates(1_000);
    assert!(rates.take(native_source(1, 1, 1, 0), START_MS));
    assert_eq!(rates.tracked_at_levels(), [1, 1, 1]);
    // The /32 bucket is one token short of 20 and regains it in 90 000 ms; the /48 and the
    // base one in 360 000 ms.
    assert!(rates.take(native_source(1, 2, 5, 0), START_MS + 90_000));
    assert_eq!(
        rates.tracked_at_levels(),
        [2, 2, 1],
        "the first source's /32 was full again"
    );
    rates.sweep(START_MS + 360_000);
    assert_eq!(
        rates.tracked_at_levels(),
        [1, 1, 0],
        "the first source is full again at every level, the second at its /32 only"
    );
}

#[test]
fn each_group_table_holds_at_most_as_many_entries_as_the_cap_of_the_base_table() {
    const CAP: usize = 3;
    // A base of /40 is coarser than a /48: one base key covers many /48 keys, so the /48
    // table is the one that reaches the cap first.
    let mut rates = rates(CAP);
    let sites: Vec<_> = (0..4).map(|site| source_at(40, 0, site, 0)).collect();
    assert_eq!(taken(&mut rates, &sites), CAP);
    assert_eq!(rates.tracked_at_levels(), [1, CAP, 1]);
    // The next new /48 is refused like a new base key at the base cap, and makes no entry.
    assert!(!rates.take(source_at(40, 0, 9, 0), START_MS));
    assert_eq!(rates.tracked_at_levels(), [1, CAP, 1]);
    // A /48 that has its bucket is still counted.
    assert!(rates.take(sites[0], START_MS));
}

#[test]
fn the_base_table_at_the_cap_refuses_a_new_base_key_of_a_known_site() {
    const CAP: usize = 2;
    let mut rates = rates(CAP);
    assert_eq!(
        taken(
            &mut rates,
            &[native_source(1, 1, 1, 0), native_source(1, 1, 1, 1)]
        ),
        CAP
    );
    assert!(!rates.take(native_source(1, 1, 1, 2), START_MS));
    assert_eq!(rates.tracked_at_levels(), [CAP, 1, 1]);
}

#[test]
fn the_levels_of_a_rate_are_in_order_and_within_the_ranges_for_every_valid_rate() {
    for per_hour in 1..=60 {
        for burst in 1..=per_hour.min(20) {
            let base = PublishRate::new(per_hour, burst).unwrap();
            let [at_base, at_site, at_allocation] = Level::ALL.map(|level| base.at(level));
            assert_eq!((at_base, at_site), (base, base));
            assert!(at_allocation.per_hour() >= per_hour && at_allocation.per_hour() <= 60);
            assert!(at_allocation.burst() >= burst && at_allocation.burst() <= 20);
            assert_eq!(at_allocation.per_hour(), (4 * per_hour).min(60));
            assert_eq!(at_allocation.burst(), (4 * burst).min(20));
        }
    }
}
