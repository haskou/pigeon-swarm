// SPDX-License-Identifier: AGPL-3.0-only
//! The per-prefix `Register` limiter (holder SL-HOLD-PS597, cases C7): exact
//! integer refill, the burst, the shared key of a source-less connection, the
//! bound of the table and the rule that a dropped entry is not a reset. Time is
//! a base `Instant` plus a `Duration`, so no test sleeps and none depends on the
//! speed of the machine.

use super::*;

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3_600);
/// One nanosecond less than [`MINUTE`]: the last moment at which the next token
/// has not arrived. Spelled in nanoseconds so that no `Duration` is subtracted.
const JUST_UNDER_A_MINUTE: Duration = Duration::from_nanos(60_000_000_000 - 1);
const NANOSECOND: Duration = Duration::from_nanos(1);

fn prefix(n: u32) -> SourcePrefix {
    SourcePrefix::V4(n)
}

fn default_limiter(cap: usize) -> RegisterLimiter {
    RegisterLimiter::new(RegisterRate::default(), cap)
}

/// How many requests of `source` are admitted at `now`, one after another,
/// until the first refusal (at most `limit`, so a broken limiter ends).
fn admitted_in_a_row(
    limiter: &mut RegisterLimiter,
    source: Option<SourcePrefix>,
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
fn the_defaults_are_a_burst_of_sixty_four_and_sixty_an_hour() {
    let rate = RegisterRate::default();
    assert_eq!((rate.burst(), rate.per_hour()), (64, 60));
    assert_eq!(RegisterRate::new(64, 60).unwrap(), rate);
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
