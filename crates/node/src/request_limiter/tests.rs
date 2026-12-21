// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the request limiter: the token bucket, the parking of buckets of
//! closed connections, and the rule that a dropped bucket is no reset.
//! Time is injected; nothing sleeps.

use std::fs;

use clap::Parser as _;

use super::*;
use crate::config::Config;
use crate::connection_gate::{SourcePrefix, native_source};

fn rate(per_second: u32, burst: u32) -> RequestRate {
    RequestRate {
        per_second: NonZeroU32::new(per_second).unwrap(),
        burst: NonZeroU32::new(burst).unwrap(),
    }
}

fn id(n: usize) -> ConnectionId {
    ConnectionId::new_unchecked(n)
}

const PARKING: ParkingLimits = ParkingLimits {
    per_prefix: 4,
    total: 16,
};

fn limiter(per_second: u32, burst: u32) -> RequestLimiter {
    RequestLimiter::new(rate(per_second, burst), PARKING)
}

fn prefix(n: u32) -> SourceKeys {
    SourceKeys::single_level(SourcePrefix::V4(n))
}

/// A limiter at the default request rate (10 a second, burst 20: a bucket is
/// full again 2 s after it was drained) with `total` parked buckets and
/// `per_prefix` per prefix.
fn default_rate_limiter(per_prefix: usize, total: usize) -> RequestLimiter {
    RequestLimiter::new(rate(10, 20), ParkingLimits { per_prefix, total })
}

/// How long a drained bucket takes to be full again at the default rate.
const TWO_SECONDS: Duration = Duration::from_secs(2);

/// Requests `connection` is served when it sends as many as it can at `at`.
fn served_at(limiter: &mut RequestLimiter, connection: usize, at: Instant) -> u32 {
    let mut served = 0;
    while served < 1000 && limiter.allow(id(connection), at) {
        served += 1;
    }
    served
}

/// Opens a connection from `source` at `at` and spends every request it is
/// given; returns how many it was served.
fn open_and_spend_all(
    limiter: &mut RequestLimiter,
    connection: usize,
    source: SourceKeys,
    at: Instant,
) -> u32 {
    limiter.open(id(connection), Some(source), at);
    served_at(limiter, connection, at)
}

/// Opens a connection from `source` at `at` and spends `spend` requests.
fn drain(
    limiter: &mut RequestLimiter,
    connection: usize,
    source: SourceKeys,
    spend: u32,
    at: Instant,
) {
    limiter.open(id(connection), Some(source), at);
    for _ in 0..spend {
        assert!(limiter.allow(id(connection), at));
    }
}

/// A limiter at the default rate whose store holds `total` drained buckets of
/// the prefixes `0..total`, all parked at `at` (connection ids `0..total`).
fn full_store(total: usize, at: Instant) -> RequestLimiter {
    let mut limiter = default_rate_limiter(4, total);
    for n in 0..total {
        drain(&mut limiter, n, prefix(u32::try_from(n).unwrap()), 20, at);
    }
    for n in 0..total {
        limiter.close(id(n), at);
    }
    assert_eq!(limiter.parked_buckets(), total);
    limiter
}

#[test]
fn a_new_connection_may_send_a_full_burst_and_no_more() {
    let mut limiter = limiter(10, 5);
    let start = Instant::now();
    limiter.open(id(1), None, start);
    for _ in 0..5 {
        assert!(limiter.allow(id(1), start));
    }
    assert!(!limiter.allow(id(1), start));
}

#[test]
fn the_allowance_comes_back_at_the_configured_rate() {
    let mut limiter = limiter(10, 5);
    let start = Instant::now();
    limiter.open(id(1), None, start);
    for _ in 0..5 {
        assert!(limiter.allow(id(1), start));
    }
    // 10 per second is one request per 100 ms.
    assert!(!limiter.allow(id(1), start + Duration::from_millis(99)));
    assert!(limiter.allow(id(1), start + Duration::from_millis(100)));
    assert!(!limiter.allow(id(1), start + Duration::from_millis(100)));
    assert!(limiter.allow(id(1), start + Duration::from_millis(200)));
}

#[test]
fn a_refused_request_spends_nothing() {
    let mut limiter = limiter(1, 1);
    let start = Instant::now();
    limiter.open(id(1), None, start);
    assert!(limiter.allow(id(1), start));
    for _ in 0..1000 {
        assert!(!limiter.allow(id(1), start + Duration::from_millis(500)));
    }
    // Exactly one second after the first request, one request is earned.
    assert!(limiter.allow(id(1), start + Duration::from_secs(1)));
}

#[test]
fn idleness_never_stores_more_than_the_burst() {
    let mut limiter = limiter(10, 3);
    let start = Instant::now();
    limiter.open(id(1), None, start);
    assert!(limiter.allow(id(1), start));
    let later = start + Duration::from_secs(3600);
    for _ in 0..3 {
        assert!(limiter.allow(id(1), later));
    }
    assert!(!limiter.allow(id(1), later));
}

#[test]
fn connections_do_not_share_an_allowance() {
    let mut limiter = limiter(1, 1);
    let start = Instant::now();
    limiter.open(id(1), None, start);
    limiter.open(id(2), None, start);
    assert!(limiter.allow(id(1), start));
    assert!(!limiter.allow(id(1), start));
    assert!(limiter.allow(id(2), start));
}

#[test]
fn time_going_backwards_refills_nothing_and_does_not_rewind_the_bucket() {
    let mut limiter = limiter(1, 1);
    let start = Instant::now() + Duration::from_secs(10);
    limiter.open(id(1), None, start);
    assert!(limiter.allow(id(1), start));
    let earlier = start.checked_sub(Duration::from_secs(5)).unwrap();
    assert!(!limiter.allow(id(1), earlier));
    // Had the earlier reading rewound the bucket's clock, the five seconds
    // back to it would count as time passed and refill the request now.
    assert!(!limiter.allow(id(1), start + Duration::from_millis(1)));
    assert!(limiter.allow(id(1), start + Duration::from_secs(1)));
}

#[test]
fn a_request_on_a_connection_never_opened_is_refused_and_tracks_nothing() {
    let mut limiter = limiter(1, 2);
    let start = Instant::now();
    assert!(!limiter.allow(id(1), start));
    assert!(!limiter.allow(id(1), start + Duration::from_secs(60)));
    assert_eq!(limiter.tracked_connections(), 0);
    assert_eq!(limiter.parked_buckets(), 0);
}

#[test]
fn a_reconnecting_prefix_gets_the_drained_bucket_back_not_a_full_one() {
    let mut limiter = limiter(1, 5);
    let start = Instant::now();
    drain(&mut limiter, 1, prefix(7), 5, start);
    limiter.close(id(1), start);
    assert_eq!(limiter.parked_buckets(), 1);
    limiter.open(id(2), Some(prefix(7)), start);
    assert_eq!(limiter.parked_buckets(), 0, "taken, not copied");
    assert!(!limiter.allow(id(2), start), "the burst did not come back");
    assert!(limiter.allow(id(2), start + Duration::from_secs(1)));
}

#[test]
fn reconnect_cycling_stays_within_slots_times_burst_plus_rate_times_time() {
    // One slot, burst 5, 1 per second, a reconnect every 10 ms for 2 s.
    let mut limiter = limiter(1, 5);
    let start = Instant::now();
    let mut served = 0_u32;
    for cycle in 0..200_usize {
        let at = start + Duration::from_millis(10 * u64::try_from(cycle).unwrap());
        limiter.open(id(cycle), Some(prefix(7)), at);
        for _ in 0..5 {
            if limiter.allow(id(cycle), at) {
                served += 1;
            }
        }
        limiter.close(id(cycle), at);
    }
    // 5 + 1 x 2 s = 7, plus one for the whole-request rounding at the end.
    assert!(served <= 7, "served {served}, the bound is 7");
    assert!(served >= 6, "the bound should be reached, served {served}");
}

#[test]
fn a_bucket_that_is_full_again_is_not_parked_and_another_prefix_is_unaffected() {
    let mut limiter = limiter(1, 2);
    let start = Instant::now();
    drain(&mut limiter, 1, prefix(7), 1, start);
    limiter.close(id(1), start + Duration::from_secs(1));
    assert_eq!(limiter.parked_buckets(), 0, "full again after 1 s");
    drain(&mut limiter, 2, prefix(7), 2, start);
    limiter.close(id(2), start);
    limiter.open(id(3), Some(prefix(8)), start);
    assert!(limiter.allow(id(3), start));
    assert!(
        limiter.allow(id(3), start),
        "another prefix has its own burst"
    );
}

#[test]
fn a_parked_bucket_that_is_full_by_the_next_connection_is_just_full() {
    let mut limiter = limiter(1, 2);
    let start = Instant::now();
    drain(&mut limiter, 1, prefix(7), 2, start);
    limiter.close(id(1), start);
    let later = start + Duration::from_secs(60);
    limiter.open(id(2), Some(prefix(7)), later);
    assert!(limiter.allow(id(2), later));
    assert!(limiter.allow(id(2), later));
    assert!(!limiter.allow(id(2), later), "capped at the burst");
}

#[test]
fn a_prefix_with_several_slots_keeps_one_parked_bucket_per_slot() {
    let mut limiter = limiter(1, 3);
    let start = Instant::now();
    drain(&mut limiter, 1, prefix(7), 3, start);
    drain(&mut limiter, 2, prefix(7), 3, start);
    limiter.close(id(1), start);
    limiter.close(id(2), start);
    assert_eq!(limiter.parked_buckets(), 2);
    // Both new connections inherit a drained bucket.
    limiter.open(id(3), Some(prefix(7)), start);
    limiter.open(id(4), Some(prefix(7)), start);
    assert!(!limiter.allow(id(3), start));
    assert!(!limiter.allow(id(4), start));
}

#[test]
fn a_reconnecting_member_takes_the_fullest_parked_bucket() {
    let mut limiter = limiter(1, 4);
    let start = Instant::now();
    drain(&mut limiter, 1, prefix(7), 4, start); // drained by a neighbour
    drain(&mut limiter, 2, prefix(7), 1, start); // the member: 3 left
    limiter.close(id(1), start);
    limiter.close(id(2), start);
    limiter.open(id(3), Some(prefix(7)), start);
    for _ in 0..3 {
        assert!(limiter.allow(id(3), start));
    }
    assert!(!limiter.allow(id(3), start));
}

#[test]
fn closing_a_connection_we_dialed_parks_nothing() {
    let mut limiter = limiter(1, 2);
    let start = Instant::now();
    limiter.open(id(1), None, start);
    assert!(limiter.allow(id(1), start));
    limiter.close(id(1), start);
    limiter.close(id(1), start);
    assert_eq!(limiter.tracked_connections(), 0);
    assert_eq!(limiter.parked_buckets(), 0);
}

#[test]
fn parked_buckets_never_exceed_the_per_prefix_bound_and_keep_the_drained_ones() {
    let mut limiter = RequestLimiter::new(
        rate(1, 10),
        ParkingLimits {
            per_prefix: 2,
            total: 100,
        },
    );
    let start = Instant::now();
    // Three closes for one prefix (more than its two slots): the one that is
    // full again first is dropped.
    drain(&mut limiter, 1, prefix(7), 10, start); // empty
    drain(&mut limiter, 2, prefix(7), 5, start); // half
    drain(&mut limiter, 3, prefix(7), 1, start); // nearly full
    for connection in 1..=3 {
        limiter.close(id(connection), start);
    }
    assert_eq!(limiter.parked_buckets(), 2);
    limiter.open(id(4), Some(prefix(7)), start);
    let mut spent = 0;
    while limiter.allow(id(4), start) {
        spent += 1;
    }
    assert_eq!(spent, 5, "the fullest bucket (9 left) was the one dropped");
}

#[test]
fn parked_buckets_never_exceed_the_total_bound_whatever_the_number_of_prefixes() {
    let mut limiter = RequestLimiter::new(
        rate(1, 10),
        ParkingLimits {
            per_prefix: 4,
            total: 8,
        },
    );
    let start = Instant::now();
    for n in 0..1000_u32 {
        let connection = usize::try_from(n).unwrap();
        // Past the total a new prefix opens empty and is served nothing; its
        // empty bucket is parked all the same.
        let _ = open_and_spend_all(&mut limiter, connection, prefix(n), start);
        limiter.close(id(connection), start);
        assert!(limiter.parked_buckets() <= 8);
    }
    assert_eq!(limiter.parked_buckets(), 8);
    assert_eq!(limiter.tracked_connections(), 0);
}

#[test]
fn the_total_bound_drops_the_bucket_that_is_full_again_first() {
    let mut limiter = RequestLimiter::new(
        rate(1, 10),
        ParkingLimits {
            per_prefix: 4,
            total: 2,
        },
    );
    let start = Instant::now();
    drain(&mut limiter, 1, prefix(1), 10, start); // empty: full at +10 s
    drain(&mut limiter, 2, prefix(2), 1, start); // full at +1 s
    drain(&mut limiter, 3, prefix(3), 5, start); // full at +5 s
    for connection in 1..=3 {
        limiter.close(id(connection), start);
    }
    // Prefix 2's bucket went; prefix 1 still gets its empty bucket back.
    limiter.open(id(4), Some(prefix(1)), start);
    assert!(!limiter.allow(id(4), start));
    // Prefix 2 reopens empty until the dropped bucket would have been full.
    limiter.open(id(5), Some(prefix(2)), start);
    assert!(!limiter.allow(id(5), start), "a drop is not a reset");
    assert_eq!(limiter.parked_buckets(), 1);
    limiter.open(id(6), Some(prefix(2)), start + Duration::from_secs(1));
    assert!(limiter.allow(id(6), start + Duration::from_secs(1)));
}

// ---- A prefix with no parked bucket while the store is full ----

#[test]
fn a_new_prefix_gets_its_full_burst_one_below_the_parked_total() {
    let start = Instant::now();
    let mut limiter = default_rate_limiter(4, 6);
    for n in 0..5_usize {
        drain(
            &mut limiter,
            n,
            prefix(u32::try_from(n).unwrap()),
            20,
            start,
        );
    }
    for n in 0..5_usize {
        limiter.close(id(n), start);
    }
    assert_eq!(limiter.parked_buckets(), 5);
    assert_eq!(
        open_and_spend_all(&mut limiter, 100, prefix(100), start),
        20
    );
}

#[test]
fn a_new_prefix_starts_empty_while_the_parked_store_is_full() {
    let start = Instant::now();
    let mut limiter = full_store(6, start);
    limiter.open(id(100), Some(prefix(100)), start);
    assert!(!limiter.allow(id(100), start));
    assert!(!limiter.allow(id(100), start + Duration::from_millis(99)));
    assert!(limiter.allow(id(100), start + Duration::from_millis(100)));
    assert!(!limiter.allow(id(100), start + Duration::from_millis(100)));
}

#[test]
fn a_store_at_its_total_evicts_nothing() {
    let start = Instant::now();
    let mut limiter = full_store(6, start);
    // Nothing was dropped, so no burst is withheld: once one prefix takes its
    // bucket back and leaves room, a new prefix gets a full burst.
    assert_eq!(open_and_spend_all(&mut limiter, 100, prefix(0), start), 0);
    assert_eq!(limiter.parked_buckets(), 5);
    assert_eq!(
        open_and_spend_all(&mut limiter, 101, prefix(101), start),
        20
    );
    // Every other prefix still has its own parked bucket.
    for n in 1..6_usize {
        let source = prefix(u32::try_from(n).unwrap());
        assert_eq!(open_and_spend_all(&mut limiter, 200 + n, source, start), 0);
    }
}

#[test]
fn one_bucket_past_the_total_evicts_the_bucket_full_first_and_stays_at_the_total() {
    let start = Instant::now();
    let mut limiter = default_rate_limiter(4, 6);
    // Prefix n spends 10 + n requests, so prefix 0 is full again first.
    for n in 0..7_usize {
        let spend = 10 + u32::try_from(n).unwrap();
        drain(
            &mut limiter,
            n,
            prefix(u32::try_from(n).unwrap()),
            spend,
            start,
        );
    }
    for n in 0..7_usize {
        limiter.close(id(n), start);
    }
    assert_eq!(limiter.parked_buckets(), 6, "the store stays at its total");
    // Prefix 1 takes its bucket back (spent 11, 9 left) and makes room.
    assert_eq!(open_and_spend_all(&mut limiter, 100, prefix(1), start), 9);
    // Prefix 0 lost its bucket: empty, not the 10 it had left.
    assert_eq!(open_and_spend_all(&mut limiter, 101, prefix(0), start), 0);
    // Prefix 6 kept the bucket it had (spent 16, 4 left).
    assert_eq!(open_and_spend_all(&mut limiter, 102, prefix(6), start), 4);
}

#[test]
fn a_tie_between_buckets_drops_the_one_parked_first() {
    let start = Instant::now();
    let mut limiter = default_rate_limiter(4, 2);
    for n in 0..3_usize {
        drain(
            &mut limiter,
            n,
            prefix(u32::try_from(n).unwrap()),
            20,
            start,
        );
    }
    for n in 0..3_usize {
        limiter.close(id(n), start);
    }
    let later = start + Duration::from_secs(1);
    // Prefix 1 kept its bucket and earned 10 in the second.
    assert_eq!(open_and_spend_all(&mut limiter, 100, prefix(1), later), 10);
    // Prefix 0 lost its bucket and is withheld for another second.
    assert_eq!(open_and_spend_all(&mut limiter, 101, prefix(0), later), 0);
}

#[test]
fn an_evicted_prefix_reopens_empty_while_the_store_is_full() {
    let start = Instant::now();
    let mut limiter = default_rate_limiter(4, 2);
    for n in 0..3_usize {
        drain(
            &mut limiter,
            n,
            prefix(u32::try_from(n).unwrap()),
            20,
            start,
        );
    }
    for n in 0..3_usize {
        limiter.close(id(n), start);
    }
    assert_eq!(limiter.parked_buckets(), 2);
    assert_eq!(open_and_spend_all(&mut limiter, 100, prefix(0), start), 0);
}

#[test]
fn an_evicted_prefix_reopens_empty_after_a_take_makes_room() {
    let start = Instant::now();
    let mut limiter = default_rate_limiter(4, 2);
    for n in 0..3_usize {
        drain(
            &mut limiter,
            n,
            prefix(u32::try_from(n).unwrap()),
            20,
            start,
        );
    }
    for n in 0..3_usize {
        limiter.close(id(n), start);
    }
    // Prefix 1 takes its bucket: the store has room, the dropped bucket of
    // prefix 0 would still be drained.
    limiter.open(id(100), Some(prefix(1)), start);
    assert_eq!(limiter.parked_buckets(), 1);
    assert_eq!(open_and_spend_all(&mut limiter, 101, prefix(0), start), 0);
}

#[test]
fn an_evicted_prefix_reopens_empty_after_a_refill_makes_room() {
    let start = Instant::now();
    // One bucket per prefix; the store is large.
    let mut limiter = default_rate_limiter(1, 100);
    drain(&mut limiter, 1, prefix(1), 1, start); // light: full again at +100 ms
    drain(&mut limiter, 2, prefix(2), 20, start);
    drain(&mut limiter, 3, prefix(2), 20, start);
    limiter.close(id(1), start);
    limiter.close(id(2), start);
    limiter.close(id(3), start); // past the share of prefix 2: one bucket is dropped
    assert_eq!(limiter.parked_buckets(), 2);
    // At +500 ms the light bucket is full again and gone: the store has room,
    // but the dropped bucket of prefix 2 would still be drained until +2 s.
    let later = start + Duration::from_millis(500);
    assert_eq!(open_and_spend_all(&mut limiter, 100, prefix(9), later), 0);
    assert_eq!(limiter.parked_buckets(), 1, "the light bucket was removed");
}

#[test]
fn the_burst_comes_back_when_the_evicted_bucket_would_be_full() {
    let build = || {
        let start = Instant::now();
        let mut limiter = default_rate_limiter(4, 1);
        for n in 0..2_usize {
            drain(
                &mut limiter,
                n,
                prefix(u32::try_from(n).unwrap()),
                20,
                start,
            );
        }
        for n in 0..2_usize {
            limiter.close(id(n), start);
        }
        // Prefix 1 takes its bucket: the store is empty, prefix 0 lost its own.
        limiter.open(id(50), Some(prefix(1)), start);
        assert_eq!(limiter.parked_buckets(), 0);
        (limiter, start)
    };
    let (mut limiter, start) = build();
    let just_before = (start + TWO_SECONDS)
        .checked_sub(Duration::from_micros(1))
        .unwrap();
    assert_eq!(
        open_and_spend_all(&mut limiter, 100, prefix(0), just_before),
        0
    );
    let (mut limiter, start) = build();
    let exactly = start + TWO_SECONDS;
    assert_eq!(
        open_and_spend_all(&mut limiter, 100, prefix(0), exactly),
        20
    );
}

#[test]
fn a_later_eviction_never_shortens_the_withheld_time() {
    let start = Instant::now();
    let mut limiter = default_rate_limiter(4, 2);
    // Three drained buckets and a light one, all open before any closes.
    for n in 0..3_usize {
        drain(
            &mut limiter,
            n,
            prefix(u32::try_from(n).unwrap()),
            20,
            start,
        );
    }
    drain(&mut limiter, 3, prefix(3), 1, start); // full again at +100 ms
    limiter.close(id(0), start);
    limiter.close(id(1), start);
    // Prefix 0 was dropped: the burst is withheld until +2 s.
    limiter.close(id(2), start);
    // The light bucket is the one dropped now: it would be full at +100 ms.
    limiter.close(id(3), start);
    // Prefix 1 takes its bucket back and leaves room in the store.
    limiter.open(id(100), Some(prefix(1)), start);
    let later = start + Duration::from_millis(200);
    assert_eq!(open_and_spend_all(&mut limiter, 101, prefix(9), later), 0);
}

#[test]
fn thirty_three_prefixes_gain_no_fresh_burst_at_a_total_of_512() {
    // The escape of the security review (L05): at the old total of 512 and a
    // prefix share of 16, 33 prefixes hold 528 buckets, so 16 are dropped and
    // those 16 reopened with a fresh burst of 20 (320 requests past the bound).
    const PREFIXES: u32 = 33;
    const SLOTS: usize = 16;
    let start = Instant::now();
    let mut limiter = default_rate_limiter(SLOTS, 512);
    // Every connection is open before any closes, so each starts full.
    for connection in 0..(PREFIXES as usize * SLOTS) {
        let source = prefix(u32::try_from(connection / SLOTS).unwrap());
        drain(&mut limiter, connection, source, 20, start);
    }
    for connection in 0..(PREFIXES as usize * SLOTS) {
        limiter.close(id(connection), start);
    }
    assert_eq!(limiter.parked_buckets(), 512);
    // Every prefix reconnects as many times as it had slots, at the same time.
    let mut served = 0;
    for connection in 0..(PREFIXES as usize * SLOTS) {
        let source = prefix(u32::try_from(connection / SLOTS).unwrap());
        served += open_and_spend_all(&mut limiter, 10_000 + connection, source, start);
    }
    assert_eq!(served, 0, "no prefix got a burst back");
}

#[test]
fn a_connection_started_empty_earns_at_the_configured_rate() {
    let start = Instant::now();
    let mut limiter = full_store(2, start);
    limiter.open(id(100), Some(prefix(100)), start);
    let mut served = 0_u32;
    for tick in 1..=30_u64 {
        let at = start + Duration::from_millis(100 * tick);
        if limiter.allow(id(100), at) {
            served += 1;
        }
        // One request per tick at most: the rate, with no stored burst.
        assert!(!limiter.allow(id(100), at), "tick {tick}");
        if tick == 20 {
            assert_eq!(served, 20, "20 requests after 2 s");
        }
    }
    assert_eq!(served, 30, "one request per 100 ms and no more");
    // Idle for 2 s: the connection holds a burst of 20 and no more.
    let mut limiter = full_store(2, start);
    limiter.open(id(100), Some(prefix(100)), start);
    assert_eq!(served_at(&mut limiter, 100, start + TWO_SECONDS), 20);
}

#[test]
fn a_bucket_full_again_does_not_count_and_the_burst_returns() {
    let start = Instant::now();
    let mut limiter = full_store(3, start);
    let later = start + TWO_SECONDS;
    assert_eq!(
        open_and_spend_all(&mut limiter, 100, prefix(100), later),
        20
    );
    assert_eq!(limiter.parked_buckets(), 0, "the full buckets were removed");
}

#[test]
fn a_prefix_with_a_parked_bucket_takes_it_while_the_burst_is_withheld() {
    let start = Instant::now();
    let mut limiter = default_rate_limiter(1, 100);
    drain(&mut limiter, 1, prefix(1), 5, start); // 15 left
    drain(&mut limiter, 2, prefix(2), 20, start);
    drain(&mut limiter, 3, prefix(2), 20, start);
    for connection in 1..=3 {
        limiter.close(id(connection), start);
    }
    // Prefix 2 is past its share: its dropped bucket withholds the burst, and
    // prefix 1 still has the bucket it parked.
    assert_eq!(open_and_spend_all(&mut limiter, 100, prefix(1), start), 15);
}

#[test]
fn the_fullest_bucket_is_chosen_by_its_fullness_now() {
    let mut limiter = default_rate_limiter(4, 100);
    let start = Instant::now();
    limiter.open(id(1), Some(prefix(7)), start);
    limiter.open(id(2), Some(prefix(7)), start);
    for _ in 0..15 {
        assert!(limiter.allow(id(1), start));
    }
    limiter.close(id(1), start); // 5 left at t, refilled to 19 at +1.4 s
    let later = start + Duration::from_millis(1400);
    for _ in 0..10 {
        assert!(limiter.allow(id(2), later));
    }
    limiter.close(id(2), later); // 10 left at +1.4 s
    assert_eq!(open_and_spend_all(&mut limiter, 3, prefix(7), later), 19);
}

#[test]
fn dropping_past_the_prefix_share_withholds_the_burst() {
    let start = Instant::now();
    let mut limiter = default_rate_limiter(1, 100);
    drain(&mut limiter, 1, prefix(2), 20, start);
    drain(&mut limiter, 2, prefix(2), 20, start);
    limiter.close(id(1), start);
    limiter.close(id(2), start);
    assert_eq!(limiter.parked_buckets(), 1);
    // The store has room, but a bucket was dropped: a new prefix starts empty.
    assert_eq!(open_and_spend_all(&mut limiter, 100, prefix(9), start), 0);
    let after = start + TWO_SECONDS;
    assert_eq!(open_and_spend_all(&mut limiter, 101, prefix(10), after), 20);
}

#[test]
fn a_connection_we_dialed_starts_full_while_the_burst_is_withheld() {
    let start = Instant::now();
    let mut limiter = full_store(2, start);
    limiter.open(id(100), None, start);
    assert_eq!(served_at(&mut limiter, 100, start), 20);
}

// ---- The numbers the node guide states, from the default limits ----

/// The default limits as the node builds them.
fn default_limits() -> (RequestRate, ParkingLimits) {
    let config = Config::try_parse_from(["pigeon-node"]).unwrap();
    (config.request_rate(), config.parking_limits())
}

#[test]
fn the_stated_prefix_count_is_the_first_that_evicts_at_the_default_limits() {
    let (request_rate, parking) = default_limits();
    let mut limiter = RequestLimiter::new(request_rate, parking);
    let start = Instant::now();
    let mut connection = 0_usize;
    let mut first_eviction = None;
    for prefix_number in 0..5000_u32 {
        let first = connection;
        for _ in 0..parking.per_prefix {
            let _ = open_and_spend_all(&mut limiter, connection, prefix(prefix_number), start);
            connection += 1;
        }
        for closing in first..connection {
            limiter.close(id(closing), start);
        }
        let kept = limiter.parked_buckets();
        if kept < parking.per_prefix * (usize::try_from(prefix_number).unwrap() + 1) {
            first_eviction = Some(prefix_number + 1);
            break;
        }
    }
    // total / share + 1 at 65536 and 16.
    assert_eq!(first_eviction, Some(4097));
    // Holding the store at its total: each bucket is full again after
    // burst / rate seconds, so the handshakes a second are total x rate / burst.
    let total = u64::try_from(parking.total).unwrap();
    let handshakes_per_second =
        total * u64::from(request_rate.per_second.get()) / u64::from(request_rate.burst.get());
    assert_eq!(handshakes_per_second, 32_768);
    let guide = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/guide/node.md"
    ))
    .unwrap();
    for stated in ["4097 distinct source prefixes", "32768 handshakes a second"] {
        assert!(
            guide.contains(stated),
            "the node guide does not state `{stated}`"
        );
    }
}

// ---- Random churn never beats the bound ----

/// A small deterministic generator (xorshift64*), so the churn is the same on
/// every run and needs no dependency.
struct Churn(u64);

impl Churn {
    fn next_value(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next_value() % u64::try_from(bound).unwrap()).unwrap()
    }
}

#[test]
fn no_prefix_is_served_past_slots_times_burst_plus_rate_under_random_churn() {
    const SLOTS: usize = 2;
    const PREFIXES: usize = 5;
    const BURST: u64 = 3;
    const PER_SECOND: u64 = 2;
    let mut limiter = RequestLimiter::new(
        rate(2, 3),
        ParkingLimits {
            per_prefix: SLOTS,
            total: 6,
        },
    );
    let start = Instant::now();
    let mut churn = Churn(0x9E37_79B9_7F4A_7C15);
    let mut open: Vec<Vec<usize>> = vec![Vec::new(); PREFIXES];
    let mut served: Vec<Vec<u64>> = vec![Vec::new(); PREFIXES];
    let mut next_connection = 0_usize;
    let mut elapsed_micros = 0_u64;
    for _ in 0..8000 {
        elapsed_micros += churn.next_value() % 20_000;
        let now = start + Duration::from_micros(elapsed_micros);
        let owner = churn.below(PREFIXES);
        let source = prefix(u32::try_from(owner).unwrap());
        match churn.below(3) {
            0 if open[owner].len() < SLOTS => {
                limiter.open(id(next_connection), Some(source), now);
                open[owner].push(next_connection);
                next_connection += 1;
            }
            1 if !open[owner].is_empty() => {
                let index = churn.below(open[owner].len());
                limiter.close(id(open[owner].swap_remove(index)), now);
            }
            _ if !open[owner].is_empty() => {
                let index = churn.below(open[owner].len());
                if limiter.allow(id(open[owner][index]), now) {
                    served[owner].push(elapsed_micros);
                }
            }
            _ => {}
        }
    }
    for (owner, times) in served.iter().enumerate() {
        assert!(times.len() > 50, "prefix {owner} was barely served");
        for first in 0..times.len() {
            for last in first..times.len() {
                let window_micros = times[last] - times[first];
                let count = u64::try_from(last - first + 1).unwrap();
                let bound = u64::try_from(SLOTS).unwrap()
                    * (BURST + PER_SECOND * window_micros / 1_000_000);
                assert!(
                    count <= bound,
                    "prefix {owner}: {count} requests in {window_micros} us, bound {bound}"
                );
            }
        }
    }
}

// ---- The levels of a native IPv6 source (ADR 0021 section 2.0, "IPv6 levels") ----

/// Opens a connection from `source`, spends every request it is given and closes it, all at
/// `at`: the whole life of one connection of a source that rotates its prefixes. Returns how
/// many requests it was served.
fn cycle(limiter: &mut RequestLimiter, connection: usize, source: SourceKeys, at: Instant) -> u32 {
    let served = open_and_spend_all(limiter, connection, source, at);
    limiter.close(id(connection), at);
    served
}

/// A limiter at the defaults of the node: 16 buckets per prefix, 65 536 in all, so a `/48`
/// keeps 16 and a `/32` 64.
fn node_default_limiter() -> RequestLimiter {
    default_rate_limiter(16, 65_536)
}

#[test]
fn forty_base_prefixes_of_one_site_keep_one_site_share_of_buckets_and_serve_17_bursts() {
    let start = Instant::now();
    let mut limiter = node_default_limiter();
    let served: u32 = (0..40_u16)
        .map(|subnet| {
            let source = native_source(1, 1, 1, subnet);
            cycle(&mut limiter, usize::from(subnet), source, start)
        })
        .sum();
    // Sixteen buckets are kept; the 17th close drops one and withholds the burst, so the 18th
    // prefix and every later one opens empty. Without the /48 share all 40 would be served 20.
    assert_eq!(limiter.parked_buckets(), 16);
    assert_eq!(served, 17 * 20);
}

#[test]
fn a_site_that_is_not_the_drained_one_is_served_in_full_and_the_drained_one_opens_empty() {
    let start = Instant::now();
    let mut limiter = node_default_limiter();
    for subnet in 0..40_u16 {
        cycle(
            &mut limiter,
            usize::from(subnet),
            native_source(1, 1, 1, subnet),
            start,
        );
    }
    // The drop at the cap of the drained /48 withholds the burst from that /48 alone: another
    // /48 and another /32 are served the whole burst, the drained one opens empty and earns at
    // the rate, and has its full burst once the dropped bucket would have been full again.
    assert_eq!(
        open_and_spend_all(&mut limiter, 100, native_source(1, 1, 2, 0), start),
        20
    );
    assert_eq!(
        open_and_spend_all(&mut limiter, 101, native_source(1, 2, 1, 0), start),
        20
    );
    limiter.open(id(102), Some(native_source(1, 1, 1, 200)), start);
    assert!(!limiter.allow(id(102), start));
    assert!(limiter.allow(id(102), start + Duration::from_millis(100)));
    assert_eq!(
        open_and_spend_all(
            &mut limiter,
            103,
            native_source(1, 1, 1, 201),
            start + TWO_SECONDS
        ),
        20
    );
}

#[test]
fn a_drop_at_the_allocation_cap_withholds_the_burst_from_that_allocation_alone() {
    let start = Instant::now();
    let mut limiter = node_default_limiter();
    for site in 0..100_u16 {
        cycle(
            &mut limiter,
            usize::from(site),
            native_source(1, 1, site, 0),
            start,
        );
    }
    limiter.open(id(200), Some(native_source(1, 1, 500, 0)), start);
    assert!(
        !limiter.allow(id(200), start),
        "the drained /32 opens empty"
    );
    assert_eq!(
        open_and_spend_all(&mut limiter, 201, native_source(1, 2, 1, 0), start),
        20,
        "another /32 is served in full"
    );
}

#[test]
fn a_drop_at_a_group_cap_does_not_shorten_or_lengthen_another_groups_wait() {
    let start = Instant::now();
    let mut limiter = node_default_limiter();
    for subnet in 0..40_u16 {
        cycle(
            &mut limiter,
            usize::from(subnet),
            native_source(1, 1, 1, subnet),
            start + Duration::from_millis(u64::from(subnet)),
        );
    }
    // The wait ends 2 s after the last drop, per group, then the entry is gone.
    let after = start + TWO_SECONDS + Duration::from_millis(100);
    assert_eq!(
        open_and_spend_all(&mut limiter, 300, native_source(1, 1, 1, 250), after),
        20
    );
    assert_eq!(
        limiter.parked.withheld_groups(),
        0,
        "an elapsed wait is dropped"
    );
}

#[test]
fn a_hundred_sites_of_one_allocation_keep_64_buckets_and_serve_65_bursts() {
    let start = Instant::now();
    let mut limiter = node_default_limiter();
    let served: u32 = (0..100_u16)
        .map(|site| {
            cycle(
                &mut limiter,
                usize::from(site),
                native_source(1, 1, site, 0),
                start,
            )
        })
        .sum();
    // The /32 keeps min(4 x 16, 65 536 / 2) = 64; no /48 has more than one.
    assert_eq!(limiter.parked_buckets(), 64);
    assert_eq!(served, 65 * 20);
    assert_eq!(limiter.parked.level_keys(), [64, 64, 64]);
}

#[test]
fn the_allocation_cap_is_at_most_half_of_the_total_and_never_below_the_site_cap() {
    let start = Instant::now();
    // Total 40: the /32 keeps min(64, 20) = 20; with a total of 20 it keeps the 16 of the /48.
    for (total, kept) in [(40, 20), (20, 16)] {
        let mut limiter = default_rate_limiter(16, total);
        for site in 0..30_u16 {
            cycle(
                &mut limiter,
                usize::from(site),
                native_source(1, 1, site, 0),
                start,
            );
        }
        assert_eq!(limiter.parked_buckets(), kept, "total {total}");
    }
}

#[test]
fn a_single_level_source_keeps_the_prefix_share_alone() {
    let start = Instant::now();
    let mut limiter = node_default_limiter();
    for n in 0..40_u32 {
        let source = SourceKeys::single_level(SourcePrefix::V4(n));
        assert_eq!(cycle(&mut limiter, n as usize, source, start), 20);
    }
    assert_eq!(
        limiter.parked_buckets(),
        40,
        "an IPv4 prefix has no /48 or /32 to share"
    );
    assert_eq!(limiter.parked.level_keys(), [40, 0, 0]);
}

/// The source of the `n`th connection of a drain.
type SourceOf = fn(usize) -> SourceKeys;

#[test]
fn every_level_starts_a_restart_empty_with_full_buckets() {
    let start = Instant::now();
    // Drain the base prefix (17 connections of one prefix), the /48 and the /32.
    let drains: [(&str, SourceOf); 3] = [
        ("base", |_| native_source(1, 1, 1, 0)),
        ("site", |n| {
            native_source(1, 1, 1, u16::try_from(n).unwrap())
        }),
        ("allocation", |n| {
            native_source(1, 1, u16::try_from(n).unwrap(), 0)
        }),
    ];
    for (level, source_of) in drains {
        let mut limiter = node_default_limiter();
        for n in 0..70_usize {
            cycle(&mut limiter, n, source_of(n), start);
        }
        assert!(limiter.parked_buckets() > 0, "{level}");
        let mut restarted = node_default_limiter();
        assert_eq!(restarted.parked_buckets(), 0, "{level}");
        assert_eq!(restarted.parked.level_keys(), [0, 0, 0], "{level}");
        assert_eq!(
            open_and_spend_all(&mut restarted, 1000, source_of(0), start),
            20,
            "{level}"
        );
    }
}

#[test]
fn a_parked_bucket_that_is_full_again_leaves_every_level() {
    let start = Instant::now();
    let mut limiter = node_default_limiter();
    cycle(&mut limiter, 1, native_source(1, 1, 1, 0), start);
    assert_eq!(limiter.parked.level_keys(), [1, 1, 1]);
    // The next open purges what is full again, at every level.
    limiter.open(id(2), Some(native_source(1, 2, 9, 0)), start + TWO_SECONDS);
    assert_eq!(limiter.parked.level_keys(), [0, 0, 0]);
}

#[test]
fn no_level_holds_more_than_the_total_and_a_new_site_at_the_total_is_handled_like_a_new_prefix() {
    let start = Instant::now();
    let mut limiter = default_rate_limiter(2, 4);
    for site in 0..6_u16 {
        cycle(
            &mut limiter,
            usize::from(site),
            native_source(1, 1, site, 0),
            start,
        );
        assert!(limiter.parked.level_keys().iter().all(|keys| *keys <= 4));
    }
    assert_eq!(
        limiter.parked_buckets(),
        2,
        "the /32 keeps min(8, 2), never below the share 2"
    );
    // A new /48 finds no bucket and, with a drop withheld, opens empty: a drop is not a reset.
    limiter.open(id(100), Some(native_source(1, 1, 50, 0)), start);
    assert!(!limiter.allow(id(100), start));
}
