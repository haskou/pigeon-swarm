// SPDX-License-Identifier: AGPL-3.0-only
//! How fast one connection may send mailbox requests (PS-128, spec §4.5:
//! "request limits per device and per peer").
//!
//! A token bucket per connection: it holds up to `burst` requests, gains
//! `per_second` of them every second, and one request spends one. A request
//! that finds the bucket empty is not served, so a flood costs the node no
//! store access, no signature check and no challenge.
//!
//! **Reconnecting does not refill the bucket.** A bucket belongs to a
//! connection, but the bound the spec states for a source prefix is "slots x
//! rate", so a connection that closes *parks* its bucket under its source
//! prefix until the bucket would be full again, and the next connection from
//! that prefix takes a parked bucket instead of a fresh full one. Over a time
//! `t`, a prefix with `k` connection slots can therefore have at most
//! `k x (burst + rate x t)` requests served, however often it reconnects
//! (probe of the security review: 1980 requests in 2 s before parking, against
//! a bound of 7 for one slot).
//!
//! **The parked buckets are bounded**, so reconnect churn cannot become a
//! memory attack: at most `per_prefix` per prefix (the prefix share of
//! incoming connections) and at most `total` over all prefixes (the total of
//! incoming connections). Past a bound the bucket that regains fullness first
//! is dropped, because it carries the least information: a full bucket is the
//! same as no bucket. The residual: an attacker who controls more distinct
//! prefixes than `total` can make a prefix's parked bucket fall out and so get
//! a fresh burst; each such prefix still pays one connection slot, one
//! handshake and the prefix share.
//!
//! The arithmetic is in integers, in millionths of a request, so a long-lived
//! connection never drifts the way a floating-point sum would.

use std::{
    collections::HashMap,
    num::NonZeroU32,
    time::{Duration, Instant},
};

use libp2p::swarm::ConnectionId;

use crate::connection_gate::SourcePrefix;

/// Millionths of a request in one request.
const MICRO_PER_REQUEST: u64 = 1_000_000;

/// The request rate of one connection. Both numbers come from the validated
/// node configuration; neither can be zero, so a connection can always make
/// progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestRate {
    /// Requests a connection may sustain per second.
    pub per_second: NonZeroU32,
    /// Requests a connection may send at once after being idle; at least one.
    pub burst: NonZeroU32,
}

/// How many buckets of closed connections are kept. Both numbers come from the
/// connection limits: the prefix share and the total of incoming connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParkingLimits {
    /// Most parked buckets for one source prefix.
    pub per_prefix: usize,
    /// Most parked buckets over all source prefixes.
    pub total: usize,
}

#[derive(Clone, Copy)]
struct Bucket {
    /// What the bucket holds, in millionths of a request, never above the
    /// burst.
    micro_tokens: u64,
    /// When `micro_tokens` was last brought up to date.
    refreshed_at: Instant,
}

/// A connection's bucket and the prefix it is parked under when it closes.
struct Tracked {
    bucket: Bucket,
    /// `None` for connections we dialed: those have no source to group by and
    /// their bucket is dropped on close.
    source: Option<SourcePrefix>,
}

/// The buckets of open connections and the parked buckets of closed ones.
pub struct RequestLimiter {
    rate: RequestRate,
    parking: ParkingLimits,
    open: HashMap<ConnectionId, Tracked>,
    parked: HashMap<SourcePrefix, Vec<Bucket>>,
    parked_total: usize,
}

impl RequestLimiter {
    /// A limiter with no bucket yet, under `rate` and `parking`.
    #[must_use]
    pub fn new(rate: RequestRate, parking: ParkingLimits) -> Self {
        Self {
            rate,
            parking,
            open: HashMap::new(),
            parked: HashMap::new(),
            parked_total: 0,
        }
    }

    fn capacity(&self) -> u64 {
        u64::from(self.rate.burst.get()) * MICRO_PER_REQUEST
    }

    fn per_second(&self) -> u64 {
        u64::from(self.rate.per_second.get())
    }

    fn full_bucket(&self, now: Instant) -> Bucket {
        Bucket {
            micro_tokens: self.capacity(),
            refreshed_at: now,
        }
    }

    /// Brings `bucket` up to date at `now`. `now` going backwards refills
    /// nothing and does not rewind the bucket's clock.
    fn refreshed(&self, mut bucket: Bucket, now: Instant) -> Bucket {
        let elapsed = now.saturating_duration_since(bucket.refreshed_at);
        bucket.refreshed_at = bucket.refreshed_at.max(now);
        bucket.micro_tokens = bucket
            .micro_tokens
            .saturating_add(micro_requests_in(elapsed, self.per_second()))
            .min(self.capacity());
        bucket
    }

    /// When `bucket` will be full again.
    fn full_at(&self, bucket: &Bucket) -> Instant {
        let missing = self.capacity().saturating_sub(bucket.micro_tokens);
        // Millionths of a request gained per microsecond = requests per second.
        let micros = missing.div_ceil(self.per_second());
        bucket.refreshed_at + Duration::from_micros(micros)
    }

    /// Starts tracking `connection`, which came from `source` (`None` for a
    /// connection we dialed). It takes over the parked bucket of `source` that
    /// holds the most requests, or a full bucket when none is parked or the
    /// parked ones are full by now.
    pub fn open(&mut self, connection: ConnectionId, source: Option<SourcePrefix>, now: Instant) {
        let inherited = source.and_then(|prefix| self.take_parked(&prefix, now));
        let bucket = inherited.unwrap_or_else(|| self.full_bucket(now));
        self.open.insert(connection, Tracked { bucket, source });
    }

    /// The fullest parked bucket of `prefix`, brought up to date, removed from
    /// the parking. Fullest first, so that a member who reconnects is not
    /// charged for what a neighbour drained; the sum over the prefix is the
    /// same either way.
    fn take_parked(&mut self, prefix: &SourcePrefix, now: Instant) -> Option<Bucket> {
        let buckets = self.parked.get_mut(prefix)?;
        let (index, _) = buckets
            .iter()
            .enumerate()
            .max_by_key(|(_, bucket)| bucket.micro_tokens)?;
        let taken = buckets.swap_remove(index);
        if buckets.is_empty() {
            self.parked.remove(prefix);
        }
        self.parked_total -= 1;
        Some(self.refreshed(taken, now))
    }

    /// Spends one request of `connection`'s allowance at time `now`. Returns
    /// `false`, and spends nothing, when the connection is over its rate.
    ///
    /// A connection that was never opened (no `open` seen) starts with a full
    /// bucket and no source, as one we dialed.
    pub fn allow(&mut self, connection: ConnectionId, now: Instant) -> bool {
        let full = self.full_bucket(now);
        let tracked = self.open.entry(connection).or_insert(Tracked {
            bucket: full,
            source: None,
        });
        let bucket = tracked.bucket;
        let mut bucket = self.refreshed(bucket, now);
        let allowed = match bucket.micro_tokens.checked_sub(MICRO_PER_REQUEST) {
            Some(left) => {
                bucket.micro_tokens = left;
                true
            }
            None => false,
        };
        if let Some(tracked) = self.open.get_mut(&connection) {
            tracked.bucket = bucket;
        }
        allowed
    }

    /// Stops tracking a connection that closed. A bucket that is not full yet
    /// is parked under the connection's source prefix; see the module
    /// documentation. Safe to call for a connection that was never opened.
    pub fn close(&mut self, connection: ConnectionId, now: Instant) {
        let Some(tracked) = self.open.remove(&connection) else {
            return;
        };
        let Some(prefix) = tracked.source else {
            return;
        };
        let bucket = self.refreshed(tracked.bucket, now);
        if bucket.micro_tokens >= self.capacity() {
            return;
        }
        self.parked.entry(prefix).or_default().push(bucket);
        self.parked_total += 1;
        self.enforce_parking_bounds(&prefix);
    }

    fn enforce_parking_bounds(&mut self, prefix: &SourcePrefix) {
        while self.parked.get(prefix).map_or(0, Vec::len) > self.parking.per_prefix {
            self.drop_fullest(Some(prefix));
        }
        while self.parked_total > self.parking.total {
            self.drop_fullest(None);
        }
    }

    /// Drops the parked bucket that regains fullness first, among the parked
    /// buckets of `only` or, for `None`, of all prefixes.
    fn drop_fullest(&mut self, only: Option<&SourcePrefix>) {
        let limiter = &*self;
        let victim = limiter
            .parked
            .iter()
            .filter(|(prefix, _)| only.is_none_or(|wanted| wanted == *prefix))
            .flat_map(|(prefix, buckets)| {
                buckets
                    .iter()
                    .enumerate()
                    .map(move |(index, bucket)| (*prefix, index, limiter.full_at(bucket)))
            })
            .min_by_key(|(_, _, full_at)| *full_at);
        let Some((prefix, index, _)) = victim else {
            // Nothing parked, so the counter is stale: make the loops end.
            self.parked_total = 0;
            return;
        };
        if let Some(buckets) = self.parked.get_mut(&prefix) {
            buckets.swap_remove(index);
            if buckets.is_empty() {
                self.parked.remove(&prefix);
            }
        }
        self.parked_total -= 1;
    }

    /// How many connections have a bucket (tests; bounded by the open
    /// connections once closed ones are closed here).
    #[must_use]
    pub fn tracked_connections(&self) -> usize {
        self.open.len()
    }

    /// How many buckets are parked (tests; bounded by [`ParkingLimits`]).
    #[must_use]
    pub fn parked_buckets(&self) -> usize {
        self.parked_total
    }
}

/// Millionths of a request earned in `elapsed` at `per_second`, saturating.
fn micro_requests_in(elapsed: Duration, per_second: u64) -> u64 {
    u64::try_from(elapsed.as_micros())
        .unwrap_or(u64::MAX)
        .saturating_mul(per_second)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn prefix(n: u32) -> SourcePrefix {
        SourcePrefix::V4(n)
    }

    #[test]
    fn a_new_connection_may_send_a_full_burst_and_no_more() {
        let mut limiter = limiter(10, 5);
        let start = Instant::now();
        for _ in 0..5 {
            assert!(limiter.allow(id(1), start));
        }
        assert!(!limiter.allow(id(1), start));
    }

    #[test]
    fn the_allowance_comes_back_at_the_configured_rate() {
        let mut limiter = limiter(10, 5);
        let start = Instant::now();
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
        assert!(limiter.allow(id(1), start));
        assert!(!limiter.allow(id(1), start));
        assert!(limiter.allow(id(2), start));
    }

    #[test]
    fn time_going_backwards_refills_nothing_and_does_not_rewind_the_bucket() {
        let mut limiter = limiter(1, 1);
        let start = Instant::now() + Duration::from_secs(10);
        assert!(limiter.allow(id(1), start));
        let earlier = start.checked_sub(Duration::from_secs(5)).unwrap();
        assert!(!limiter.allow(id(1), earlier));
        // Had the earlier reading rewound the bucket's clock, the five seconds
        // back to it would count as time passed and refill the request now.
        assert!(!limiter.allow(id(1), start + Duration::from_millis(1)));
        assert!(limiter.allow(id(1), start + Duration::from_secs(1)));
    }

    #[test]
    fn a_connection_that_was_never_opened_starts_with_a_full_burst() {
        let mut limiter = limiter(1, 2);
        let start = Instant::now();
        assert!(limiter.allow(id(1), start));
        assert!(limiter.allow(id(1), start));
        assert!(!limiter.allow(id(1), start));
    }

    /// Opens a connection from `prefix` and spends `spend` requests at `at`.
    fn drain(
        limiter: &mut RequestLimiter,
        connection: usize,
        source: SourcePrefix,
        spend: u32,
        at: Instant,
    ) {
        limiter.open(id(connection), Some(source), at);
        for _ in 0..spend {
            assert!(limiter.allow(id(connection), at));
        }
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
        // Three closes for one prefix (more than its two slots): the fullest
        // is dropped.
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
            drain(&mut limiter, connection, prefix(n), 1, start);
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
        limiter.open(id(5), Some(prefix(2)), start);
        assert!(limiter.allow(id(5), start));
        assert_eq!(limiter.parked_buckets(), 1);
    }
}
