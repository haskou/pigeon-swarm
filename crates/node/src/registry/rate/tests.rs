// SPDX-License-Identifier: AGPL-3.0-only
//! The per-prefix `Register` limiter: exact
//! integer refill, the burst, the shared key of a source-less connection, the
//! bound of the table and the rule that a dropped entry is not a reset. Time is
//! a base `Instant` plus a `Duration`, so no test sleeps and none depends on the
//! speed of the machine.

use super::*;
use crate::connection_gate::{Level, SourcePrefix, native_source};

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3_600);
/// One nanosecond less than [`MINUTE`]: the last moment at which the next token
/// has not arrived. Spelled in nanoseconds so that no `Duration` is subtracted.
const JUST_UNDER_A_MINUTE: Duration = Duration::from_nanos(60_000_000_000 - 1);
const NANOSECOND: Duration = Duration::from_nanos(1);

fn prefix(n: u32) -> SourceKeys {
    SourceKeys::single_level(SourcePrefix::V4(n))
}

fn default_limiter(cap: usize) -> RegisterLimiter {
    RegisterLimiter::new(RegisterRate::default(), cap)
}

/// How many requests of `source` are admitted at `now`, one after another,
/// until the first refusal (at most `limit`, so a broken limiter ends).
fn admitted_in_a_row(
    limiter: &mut RegisterLimiter,
    source: Option<SourceKeys>,
    now: Instant,
    limit: u32,
) -> u32 {
    (0..limit)
        .take_while(|_| limiter.admit(source, now))
        .count()
        .try_into()
        .unwrap()
}

#[test]
fn the_rate_is_validated_at_both_ends_of_both_ranges_and_names_the_flag() {
    for burst in [MIN_BURST, MAX_BURST] {
        assert!(RegisterRate::new(burst, 60).is_ok(), "burst {burst}");
    }
    for per_hour in [MIN_PER_HOUR, MAX_PER_HOUR] {
        assert!(
            RegisterRate::new(64, per_hour).is_ok(),
            "per hour {per_hour}"
        );
    }
    for burst in [0, MAX_BURST + 1] {
        let error = RegisterRate::new(burst, 60).unwrap_err();
        assert_eq!(error, RegisterRateError::BurstOutOfRange);
        assert!(error.to_string().contains("--register-burst-per-prefix"));
    }
    for per_hour in [0, MAX_PER_HOUR + 1] {
        let error = RegisterRate::new(64, per_hour).unwrap_err();
        assert_eq!(error, RegisterRateError::PerHourOutOfRange);
        assert!(
            error
                .to_string()
                .contains("--registers-per-hour-per-prefix")
        );
    }
}

#[test]
fn a_prefix_gets_its_burst_and_then_a_refusal() {
    let now = Instant::now();
    let mut limiter = default_limiter(16);
    assert_eq!(
        admitted_in_a_row(&mut limiter, Some(prefix(1)), now, 200),
        64
    );
    assert!(!limiter.admit(Some(prefix(1)), now));
}

#[test]
fn another_prefix_is_not_affected_by_a_drained_one() {
    let now = Instant::now();
    let mut limiter = default_limiter(16);
    assert_eq!(
        admitted_in_a_row(&mut limiter, Some(prefix(1)), now, 200),
        64
    );
    assert_eq!(
        admitted_in_a_row(&mut limiter, Some(prefix(2)), now, 200),
        64
    );
}

#[test]
fn a_refusal_spends_nothing() {
    let now = Instant::now();
    let mut limiter = default_limiter(16);
    admitted_in_a_row(&mut limiter, Some(prefix(1)), now, 200);
    for _ in 0..1_000 {
        assert!(!limiter.admit(Some(prefix(1)), now));
    }
    // One token after exactly a minute: a thousand refusals did not delay it.
    assert!(!limiter.admit(Some(prefix(1)), now + JUST_UNDER_A_MINUTE));
    assert!(limiter.admit(Some(prefix(1)), now + MINUTE));
}

#[test]
fn the_refill_is_one_request_a_minute_at_the_default_rate_to_the_nanosecond() {
    let now = Instant::now();
    let mut limiter = default_limiter(16);
    admitted_in_a_row(&mut limiter, Some(prefix(1)), now, 200);
    for minutes in 1..=5_u32 {
        let at = now + MINUTE * minutes;
        assert!(
            !limiter.admit(Some(prefix(1)), at.checked_sub(NANOSECOND).unwrap()),
            "one nanosecond early, minute {minutes}"
        );
        assert!(limiter.admit(Some(prefix(1)), at), "minute {minutes}");
    }
}

#[test]
fn the_refill_never_drifts_over_many_small_steps() {
    // 3 600 steps of one second earn exactly 60 requests, however the elapsed
    // time is cut: nothing is rounded away at a step.
    let start = Instant::now();
    let mut limiter = default_limiter(16);
    admitted_in_a_row(&mut limiter, Some(prefix(1)), start, 200);
    let mut admitted = 0;
    for second in 1..=3_600_u64 {
        if limiter.admit(Some(prefix(1)), start + Duration::from_secs(second)) {
            admitted += 1;
        }
    }
    assert_eq!(admitted, 60);
}

#[test]
fn an_idle_bucket_is_full_again_but_never_above_the_burst() {
    let now = Instant::now();
    let mut limiter = default_limiter(16);
    admitted_in_a_row(&mut limiter, Some(prefix(1)), now, 200);
    let much_later = now + HOUR * 1_000;
    assert_eq!(
        admitted_in_a_row(&mut limiter, Some(prefix(1)), much_later, 200),
        64
    );
}

#[test]
fn the_rate_and_the_burst_come_from_the_validated_values() {
    let now = Instant::now();
    let rate = RegisterRate::new(3, 3_600).unwrap();
    let mut limiter = RegisterLimiter::new(rate, 16);
    assert_eq!(admitted_in_a_row(&mut limiter, Some(prefix(1)), now, 50), 3);
    // 3 600 an hour is one a second.
    assert!(!limiter.admit(Some(prefix(1)), now + Duration::from_millis(999)));
    assert!(limiter.admit(Some(prefix(1)), now + Duration::from_secs(1)));
}

#[test]
fn a_clock_that_goes_backwards_refills_nothing() {
    let now = Instant::now() + HOUR;
    let mut limiter = default_limiter(16);
    admitted_in_a_row(&mut limiter, Some(prefix(1)), now, 200);
    assert!(!limiter.admit(Some(prefix(1)), now.checked_sub(HOUR).unwrap()));
    // And the step back did not rewind the bucket: the minute counts from `now`.
    assert!(!limiter.admit(Some(prefix(1)), now + JUST_UNDER_A_MINUTE));
    assert!(limiter.admit(Some(prefix(1)), now + MINUTE));
}

#[test]
fn a_connection_with_no_source_prefix_is_one_shared_key() {
    let now = Instant::now();
    let mut limiter = default_limiter(16);
    assert_eq!(admitted_in_a_row(&mut limiter, None, now, 200), 64);
    assert!(!limiter.admit(None, now));
    // A real prefix is another key.
    assert!(limiter.admit(Some(prefix(1)), now));
}

#[test]
fn a_bucket_that_is_full_again_is_dropped_by_the_sweep() {
    let now = Instant::now();
    let mut limiter = default_limiter(16);
    limiter.admit(Some(prefix(1)), now);
    limiter.admit(Some(prefix(2)), now);
    assert_eq!(limiter.tracked_prefixes(), 2);
    // One token is missing: full again after a minute.
    limiter.sweep(now + JUST_UNDER_A_MINUTE);
    assert_eq!(limiter.tracked_prefixes(), 2);
    limiter.sweep(now + MINUTE);
    assert_eq!(limiter.tracked_prefixes(), 0);
}

#[test]
fn the_table_never_passes_its_cap_and_drops_the_entry_that_is_full_again_first() {
    let now = Instant::now();
    let mut limiter = default_limiter(2);
    // Prefix 1 spends one token at `now`, prefix 2 spends two, so prefix 1 is
    // full again first.
    limiter.admit(Some(prefix(1)), now);
    limiter.admit(Some(prefix(2)), now);
    limiter.admit(Some(prefix(2)), now);
    // A third prefix finds the table full: prefix 1 goes.
    limiter.admit(Some(prefix(3)), now);
    assert_eq!(limiter.tracked_prefixes(), 2);
    // Prefix 2 still has its entry, with two tokens spent: 62 left.
    assert_eq!(
        admitted_in_a_row(&mut limiter, Some(prefix(2)), now, 200),
        62
    );
}

#[test]
fn a_prefix_without_an_entry_opens_empty_while_a_dropped_entry_is_withheld() {
    let now = Instant::now();
    let mut limiter = default_limiter(2);
    limiter.admit(Some(prefix(1)), now);
    limiter.admit(Some(prefix(2)), now);
    // The table is full: the third prefix evicts prefix 1 and opens empty, so
    // its first request is refused and takes nothing.
    assert!(!limiter.admit(Some(prefix(3)), now));
    // Prefix 1 comes back: no entry, and the drop of its entry is withheld
    // until it would have been full, so it opens empty as well.
    assert!(!limiter.admit(Some(prefix(1)), now));
}

#[test]
fn a_new_prefix_opens_full_once_the_dropped_entry_would_have_been_full_again() {
    let now = Instant::now();
    let mut limiter = default_limiter(2);
    limiter.admit(Some(prefix(1)), now);
    limiter.admit(Some(prefix(2)), now);
    // Prefix 3 drops the entry of prefix 1, withheld until it would have been full: 64 requests
    // of burst at one a minute.
    assert!(!limiter.admit(Some(prefix(3)), now));
    let later = now + Duration::from_secs(64 * 60 + 1);
    // Every entry is full again and swept, the wait is over, and a new prefix gets its burst.
    assert!(limiter.admit(Some(prefix(4)), later));
}

#[test]
fn an_empty_entry_earns_at_the_rate_and_the_withholding_ends() {
    let now = Instant::now();
    let mut limiter = default_limiter(2);
    limiter.admit(Some(prefix(1)), now);
    limiter.admit(Some(prefix(2)), now);
    assert!(!limiter.admit(Some(prefix(3)), now));
    // Earning: one request a minute, from the moment the entry opened.
    assert!(!limiter.admit(Some(prefix(3)), now + JUST_UNDER_A_MINUTE));
    assert!(limiter.admit(Some(prefix(3)), now + MINUTE));
    assert!(!limiter.admit(Some(prefix(3)), now + MINUTE));
}

#[test]
fn a_dropped_entry_is_not_a_reset() {
    let now = Instant::now();
    let mut limiter = default_limiter(1);
    // Drain prefix 1 completely, then let a second prefix push it out.
    admitted_in_a_row(&mut limiter, Some(prefix(1)), now, 200);
    assert!(!limiter.admit(Some(prefix(2)), now));
    // Prefix 1 returns right away: it must not get a fresh burst.
    assert!(!limiter.admit(Some(prefix(1)), now));
    // After the 64 minutes its drained bucket would have needed, the drop is no
    // longer withheld and a prefix without an entry opens full.
    let later = now + MINUTE * 64;
    limiter.sweep(later);
    assert_eq!(
        admitted_in_a_row(&mut limiter, Some(prefix(7)), later, 200),
        64
    );
}

#[test]
fn a_prefix_that_keeps_its_entry_is_not_affected_by_the_table_being_held_full() {
    let now = Instant::now();
    let mut limiter = default_limiter(3);
    // Prefix 1 has an entry with 63 tokens left.
    limiter.admit(Some(prefix(1)), now);
    // Others push the table past the cap; prefix 1 is the entry that is full
    // again first only if it were the earliest, so make it the latest.
    limiter.admit(Some(prefix(2)), now);
    admitted_in_a_row(&mut limiter, Some(prefix(1)), now, 3);
    limiter.admit(Some(prefix(3)), now);
    assert_eq!(limiter.tracked_prefixes(), 3);
    // Prefix 1 is still served from its own entry: it spent 4, so 60 are left.
    assert_eq!(
        admitted_in_a_row(&mut limiter, Some(prefix(1)), now, 200),
        60
    );
}

#[test]
fn a_restart_clears_the_table() {
    let now = Instant::now();
    let mut before = default_limiter(16);
    admitted_in_a_row(&mut before, Some(prefix(1)), now, 200);
    assert!(!before.admit(Some(prefix(1)), now));
    // The limiter is memory only: a new one starts empty of entries.
    let mut after = default_limiter(16);
    assert_eq!(after.tracked_prefixes(), 0);
    assert_eq!(admitted_in_a_row(&mut after, Some(prefix(1)), now, 200), 64);
}

#[test]
fn a_cap_of_zero_is_read_as_one() {
    let now = Instant::now();
    let mut limiter = default_limiter(0);
    assert!(limiter.admit(Some(prefix(1)), now));
    assert_eq!(limiter.tracked_prefixes(), 1);
}

// The levels of a native IPv6 source (ADR 0021 section 2.0, "IPv6 levels"; section 2.3.1).

/// The `/56` prefixes of one `/48` and the `/48`s of one `/32`, as the node cuts them at its
/// defaults.
fn site_source(allocation: u16, site: u16, subnet: u16) -> SourceKeys {
    native_source(1, allocation, site, subnet)
}

/// How many of `sources` are admitted at `now`, one request each, in order.
fn admitted(limiter: &mut RegisterLimiter, sources: &[Option<SourceKeys>], now: Instant) -> usize {
    sources
        .iter()
        .filter(|source| limiter.admit(**source, now))
        .count()
}

#[test]
fn forty_base_prefixes_of_one_site_drain_one_site_share_and_another_site_is_served() {
    let now = Instant::now();
    let mut limiter = default_limiter(100_000);
    // Each /56 sends until its own bucket would refuse: the /48 is what stops the 40.
    let mut served = 0;
    for subnet in 0..40 {
        served += admitted_in_a_row(&mut limiter, Some(site_source(1, 1, subnet)), now, 200);
    }
    assert_eq!(served, 64, "the burst of one /48, not 40 x 64");
    assert!(
        limiter.admit(Some(site_source(1, 2, 0)), now),
        "another /48"
    );
}

#[test]
fn the_site_and_allocation_levels_refuse_exactly_the_level_rule_numbers_at_the_defaults() {
    let now = Instant::now();
    // One /56 per /48 and 400 /48s of one /32: the /32 holds 256 = 4 x 64, not 400.
    let mut limiter = default_limiter(100_000);
    let sites: Vec<_> = (0..400).map(|site| Some(site_source(1, site, 0))).collect();
    assert_eq!(admitted(&mut limiter, &sites, now), 256);
    // Another /32 is untouched.
    assert!(limiter.admit(Some(site_source(2, 0, 0)), now));
    // The /32 earns 240 an hour: one request a quarter minute, not one a minute.
    let mut limiter = default_limiter(100_000);
    assert_eq!(admitted(&mut limiter, &sites, now), 256);
    let later = now + Duration::from_secs(15);
    assert!(limiter.admit(Some(site_source(1, 401, 0)), later));
    assert!(!limiter.admit(Some(site_source(1, 402, 0)), later));
    // The /48 earns 60 an hour like the base: one a minute.
    let mut limiter = default_limiter(100_000);
    let one_site: Vec<_> = (0..64)
        .map(|subnet| Some(site_source(1, 1, subnet)))
        .collect();
    assert_eq!(admitted(&mut limiter, &one_site, now), 64);
    assert!(!limiter.admit(Some(site_source(1, 1, 99)), now + JUST_UNDER_A_MINUTE));
    assert!(limiter.admit(Some(site_source(1, 1, 99)), now + MINUTE));
}

#[test]
fn a_refusal_at_a_coarse_level_takes_a_request_at_no_level() {
    let now = Instant::now();
    let mut limiter = default_limiter(100_000);
    let one_site: Vec<_> = (0..66)
        .map(|subnet| Some(site_source(1, 1, subnet)))
        .collect();
    assert_eq!(admitted(&mut limiter, &one_site, now), 64);
    // The two refused /56 prefixes made no entry; the /32 paid 64, not 66: 192 more sites.
    assert_eq!(limiter.tracked_at_levels(), [64, 1, 1]);
    let other_sites: Vec<_> = (2..300).map(|site| Some(site_source(1, site, 0))).collect();
    assert_eq!(admitted(&mut limiter, &other_sites, now), 192);
}

#[test]
fn every_level_starts_a_restart_with_a_full_bucket_and_an_empty_table() {
    let now = Instant::now();
    let drains: [(&str, Vec<Option<SourceKeys>>); 3] = [
        ("base", vec![Some(site_source(1, 1, 0)); 64]),
        (
            "site",
            (0..64)
                .map(|subnet| Some(site_source(1, 1, subnet)))
                .collect(),
        ),
        (
            "allocation",
            (0..256).map(|site| Some(site_source(1, site, 0))).collect(),
        ),
    ];
    for (level, sources) in drains {
        let mut limiter = default_limiter(100_000);
        assert_eq!(
            admitted(&mut limiter, &sources, now),
            sources.len(),
            "{level}"
        );
        assert!(!limiter.admit(sources[0], now), "{level} is drained");
        let mut restarted = default_limiter(100_000);
        assert_eq!(restarted.tracked_at_levels(), [0, 0, 0], "{level}");
        assert_eq!(
            admitted(&mut restarted, &sources, now),
            sources.len(),
            "{level} again"
        );
    }
}

#[test]
fn a_bucket_that_is_full_again_is_dropped_at_its_own_level_by_the_sweep() {
    let now = Instant::now();
    let mut limiter = default_limiter(100_000);
    assert!(limiter.admit(Some(site_source(1, 1, 0)), now));
    assert_eq!(limiter.tracked_at_levels(), [1, 1, 1]);
    // One token short: the /32 (240 an hour) is full again after 15 s, the other two after 60 s.
    limiter.sweep(now + Duration::from_secs(15));
    assert_eq!(limiter.tracked_at_levels(), [1, 1, 0]);
    limiter.sweep(now + MINUTE);
    assert_eq!(limiter.tracked_at_levels(), [0, 0, 0]);
}

#[test]
fn each_group_table_holds_at_most_the_cap_and_a_new_group_key_at_it_opens_empty() {
    const CAP: usize = 3;
    let now = Instant::now();
    // A base of /40 is coarser than a /48: the /48 table fills first.
    let coarse = |site: u16| {
        let address = std::net::Ipv6Addr::new(0x2001, 0xdb8, site, 0, 0, 0, 0, 1);
        crate::connection_gate::PrefixLengths::new(32, 40)
            .map(|lengths| lengths.keys_of_ip(std::net::IpAddr::V6(address)))
            .ok()
    };
    let mut limiter = default_limiter(CAP);
    let sites: Vec<_> = (0..4).map(coarse).collect();
    // The first three fill the /48 table; the fourth is a new /48 at the cap: the table drops
    // the entry that is full again first and the new key opens empty, so it is refused.
    assert_eq!(admitted(&mut limiter, &sites[..3], now), CAP);
    assert_eq!(limiter.tracked_at_levels(), [1, CAP, 1]);
    assert!(
        !limiter.admit(sites[3], now),
        "a new /48 at the cap opens empty"
    );
    assert_eq!(
        limiter.tracked_at_levels(),
        [1, CAP, 1],
        "the table never passes its cap"
    );
    // A /48 that kept its entry is not affected.
    assert!(limiter.admit(sites[1], now));
}

#[test]
fn a_dropped_group_entry_is_not_a_reset_at_its_level() {
    const CAP: usize = 2;
    let now = Instant::now();
    let mut limiter = default_limiter(CAP);
    for site in 0..3 {
        limiter.admit(Some(site_source(1, site, 0)), now);
    }
    // The third /48 found both tables at the cap and opened empty: it needs a minute.
    assert!(!limiter.admit(Some(site_source(1, 2, 0)), now + JUST_UNDER_A_MINUTE));
    assert!(limiter.admit(Some(site_source(1, 2, 0)), now + MINUTE));
}

#[test]
fn the_levels_of_a_rate_are_in_order_and_within_the_ranges_for_the_ends_of_both_ranges() {
    for burst in [MIN_BURST, 2, 64, 256, 257, MAX_BURST] {
        for per_hour in [MIN_PER_HOUR, 60, 900, 901, MAX_PER_HOUR] {
            let base = RegisterRate::new(burst, per_hour).unwrap();
            let allocation = base.at(Level::Allocation);
            assert_eq!(base.at(Level::Site), base);
            assert_eq!(allocation.burst(), (4 * burst).min(MAX_BURST));
            assert_eq!(allocation.per_hour(), (4 * per_hour).min(MAX_PER_HOUR));
        }
    }
}

// Sources that have a key at fewer levels than the tables have (an IPv4 or folded source has
// the base key alone, a connection with no IP the shared key alone): they touch no other level.

/// The sources of the `/48` number `site` of the one `/32`, an IPv6 source each.
fn v6(site: u16) -> SourceKeys {
    site_source(1, site, 0)
}

#[test]
fn a_source_with_one_level_leaves_no_entry_in_the_order_index_of_another() {
    let now = Instant::now();
    let mut limiter = default_limiter(8);
    for source in [
        Some(prefix(1)),
        None,
        Some(v6(1)),
        Some(prefix(2)),
        Some(v6(2)),
        None,
    ] {
        assert!(limiter.admit(source, now));
        assert_eq!(
            limiter.order_index_sizes(),
            limiter.tracked_at_levels(),
            "each order index holds exactly the entries of its table"
        );
    }
    assert_eq!(limiter.tracked_at_levels(), [5, 2, 1]);
}

/// A limiter of cap 2 whose `/48` table is at its cap and has just withheld the burst of a third
/// `/48`, while its base table has room: the `/56` entries of the first two `/48`s are full
/// again (a minute after their request) and the `/48` entries, which several `/56` prefixes
/// shared, are not. Returns it with the time of its last request.
fn group_tables_at_their_cap_with_room_at_the_base() -> (RegisterLimiter, Instant) {
    let start = Instant::now();
    let mut limiter = default_limiter(2);
    let at = |seconds: u64| start + Duration::from_secs(seconds);
    for (seconds, site, subnet) in [
        (0, 1, 0),
        (0, 1, 1),
        (61, 1, 2),
        (61, 1, 3),
        (122, 2, 0),
        (122, 2, 1),
    ] {
        assert!(limiter.admit(Some(site_source(1, site, subnet)), at(seconds)));
    }
    // The third `/48` finds the `/48` table at its cap: it drops the entry that is full again
    // first, and opens empty.
    assert!(!limiter.admit(Some(site_source(1, 3, 0)), at(183)));
    assert_eq!(limiter.tracked_at_levels()[1], 2);
    (limiter, at(183))
}

#[test]
fn a_source_with_one_level_never_drops_an_entry_of_a_group_table_at_its_cap() {
    let (mut limiter, now) = group_tables_at_their_cap_with_room_at_the_base();
    let before = limiter.tracked_at_levels();
    assert!(limiter.admit(Some(prefix(9)), now));
    assert!(limiter.admit(None, now));
    // The sweep that a new base key makes may drop an entry that is full again at the `/32`; no
    // entry of the `/48` table (none is full again) is dropped to make room.
    assert_eq!(
        limiter.tracked_at_levels()[1],
        before[1],
        "no /48 entry went"
    );
    assert_eq!(limiter.order_index_sizes(), limiter.tracked_at_levels());
}

#[test]
fn a_source_with_one_level_is_admitted_while_a_group_level_is_withheld_without_underflow() {
    let (mut limiter, now) = group_tables_at_their_cap_with_room_at_the_base();
    // The `/48` level opens empty for a new key; an IPv4 source and a connection with no IP
    // have no key there, so they are served at their own level and take one request.
    assert_eq!(
        admitted_in_a_row(&mut limiter, Some(prefix(5)), now, 200),
        64
    );
    assert_eq!(admitted_in_a_row(&mut limiter, None, now, 200), 64);
}

#[test]
fn the_group_tables_never_pass_the_cap_under_mixed_traffic() {
    let now = Instant::now();
    let cap = 3;
    let mut limiter = default_limiter(cap);
    for step in 0..40_u16 {
        let source = match step % 3 {
            0 => Some(prefix(u32::from(step))),
            1 => None,
            _ => Some(v6(step)),
        };
        limiter.admit(source, now);
        assert!(
            limiter.tracked_at_levels().iter().all(|held| *held <= cap),
            "step {step}: {:?}",
            limiter.tracked_at_levels()
        );
        assert_eq!(limiter.order_index_sizes(), limiter.tracked_at_levels());
    }
}

#[test]
fn a_request_of_a_source_that_has_all_its_entries_sweeps_nothing() {
    let now = Instant::now();
    let mut limiter = default_limiter(8);
    assert!(limiter.admit(Some(site_source(1, 1, 0)), now));
    assert!(limiter.admit(Some(site_source(1, 2, 0)), now));
    assert_eq!(limiter.tracked_at_levels(), [2, 2, 1]);
    // A minute later both are full again, but only a key without an entry makes the sweep.
    assert!(limiter.admit(Some(site_source(1, 1, 0)), now + MINUTE));
    assert_eq!(
        limiter.tracked_at_levels(),
        [2, 2, 1],
        "the other entry is still held"
    );
    assert!(limiter.admit(None, now + MINUTE));
    assert_eq!(
        limiter.tracked_at_levels(),
        [2, 1, 1],
        "a key without an entry sweeps"
    );
}
