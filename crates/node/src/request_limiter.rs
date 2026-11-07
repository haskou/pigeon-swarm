// SPDX-License-Identifier: AGPL-3.0-only
//! How fast one connection may send mailbox requests (PS-128, spec §4.5:
//! "request limits per device and per peer").
//!
//! A token bucket per connection: it holds up to `burst` requests, gains
//! `per_second` of them every second, and one request spends one. A request
//! that finds the bucket empty is not served, so a flood costs the node no
//! store access, no signature check and no challenge. A request on a
//! connection that was never opened is not served either, and tracks nothing.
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
//! memory attack: at most `per_prefix` per prefix (`--max-incoming-per-prefix`)
//! and at most `total` over all prefixes (`--max-parked-request-buckets`, 65536
//! by default, its own setting since PS-222). Past a bound the bucket that is
//! full again first is dropped, and the store is indexed (the private `parked`
//! module) so a close never scans it. A bucket that is full again is the same as no bucket:
//! it is removed and does not count towards the total.
//!
//! **A dropped bucket is not a reset (PS-222, SL-HOLD-PS222).** Dropping a
//! bucket that is not full yet raises `withheld_until` to the moment that
//! bucket would have been full again (never lowers it). Until then a prefix
//! with no parked bucket opens *empty*, not full, whether or not the store
//! has room at that moment; a prefix with no parked bucket also opens empty
//! while the store is at its total. An empty bucket earns at the configured
//! rate like any other, so a connection started empty has served
//! `rate x t` requests after `t`, up to the burst. With those two rules the
//! bound `k x (burst + rate x t)` holds at any total, and the eviction
//! escape of the security review (33 prefixes at a total of 512, each
//! reopening with a fresh burst of 20) is closed. A connection we dialed has
//! no source prefix and always starts full.
//!
//! **What is left (signed residual, spec §4.5).** An attacker who holds the
//! store at its total makes every new source prefix start empty, with no burst.
//! Signed text, verbatim: "first request within 100 ms dropped unanswered, then
//! full rate; prefixes with a parked bucket, open connections and --peer
//! unaffected; once withheld, parking costs handshakes only, no requests;
//! handshake rate a node takes is unmeasured in the repo". The numbers,
//! computed from the defaults (total 65536, prefix share 16, rate 10 a second,
//! burst 20): 4097 distinct source prefixes are the first
//! that make the store drop a bucket (65536 / 16 + 1). A parked bucket is full
//! again after at most burst / rate = 2 s, so holding the store at its total
//! takes 32768 handshakes a second (65536 x 10 / 20) from at least 4096
//! prefixes; once the store is full, a connection that opens empty parks an
//! empty bucket for 2 s without sending a request, so holding it costs
//! handshakes, not requests. The held store costs the attacker those
//! handshakes and the prefixes; it costs the node about 0.55 KiB per kept
//! bucket in the worst case (computed from the standard library layouts, not
//! measured): about 35 MiB at 65536, about 140 MiB at the ceiling 262144.
//!
//! The arithmetic is in integers, in millionths of a request, so a long-lived
//! connection never drifts the way a floating-point sum would.

mod parked;

use std::{
    collections::HashMap,
    num::NonZeroU32,
    time::{Duration, Instant},
};

use libp2p::swarm::ConnectionId;

use crate::connection_gate::SourcePrefix;

use parked::ParkedBuckets;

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

/// How many buckets of closed connections are kept. The prefix share comes
/// from the connection limits (`--max-incoming-per-prefix`), the total from
/// its own setting (`--max-parked-request-buckets`).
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
    open: HashMap<ConnectionId, Tracked>,
    parked: ParkedBuckets<Instant, Bucket>,
    /// The latest moment at which a bucket the store dropped would have been
    /// full again. Until then a prefix with no parked bucket opens empty.
    /// Only ever raised (`max`), so a later, lighter drop cannot shorten it.
    withheld_until: Option<Instant>,
}

impl RequestLimiter {
    /// A limiter with no bucket yet, under `rate` and `parking`.
    #[must_use]
    pub fn new(rate: RequestRate, parking: ParkingLimits) -> Self {
        Self {
            rate,
            open: HashMap::new(),
            parked: ParkedBuckets::new(parking),
            withheld_until: None,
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

    /// A bucket that has just started to fill: it is full again after
    /// `burst / per_second`, like a drained one.
    fn empty_bucket(now: Instant) -> Bucket {
        Bucket {
            micro_tokens: 0,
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
    /// connection we dialed, which starts full). A connection from a prefix
    /// takes over the fullest parked bucket of that prefix. A prefix with none
    /// opens empty while the store is at its total or a dropped bucket is
    /// still withheld, and full otherwise.
    pub fn open(&mut self, connection: ConnectionId, source: Option<SourcePrefix>, now: Instant) {
        let bucket = match source {
            Some(prefix) => self.bucket_of_prefix(&prefix, now),
            None => self.full_bucket(now),
        };
        self.open.insert(connection, Tracked { bucket, source });
    }

    /// The bucket a new connection from `prefix` starts with. Parked buckets
    /// that are full again are removed first, so they cannot hold the store at
    /// its total, and the parked bucket of the prefix is taken before the
    /// store-wide rules apply: its prefix already paid for it.
    fn bucket_of_prefix(&mut self, prefix: &SourcePrefix, now: Instant) -> Bucket {
        self.parked.purge_through(now);
        if let Some(parked) = self.parked.take(prefix) {
            return self.refreshed(parked, now);
        }
        if self.burst_is_withheld(now) {
            Self::empty_bucket(now)
        } else {
            self.full_bucket(now)
        }
    }

    /// Whether a prefix without a parked bucket must start empty at `now`.
    fn burst_is_withheld(&self, now: Instant) -> bool {
        self.parked.is_at_total() || self.withheld_until.is_some_and(|until| now < until)
    }

    /// Spends one request of `connection`'s allowance at time `now`. Returns
    /// `false`, and spends nothing, when the connection is over its rate.
    ///
    /// A connection that was never opened (no `open` seen) is refused and
    /// tracked nowhere: a late event of a closed connection must not get a
    /// fresh burst (SL-HOLD-PS222, E7).
    pub fn allow(&mut self, connection: ConnectionId, now: Instant) -> bool {
        let Some(tracked) = self.open.get(&connection) else {
            return false;
        };
        let mut bucket = self.refreshed(tracked.bucket, now);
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
        self.parked.purge_through(now);
        let full_at = self.full_at(&bucket);
        if let Some(evicted) = self.parked.park(prefix, full_at, bucket) {
            self.withheld_until = self.withheld_until.max(Some(evicted.full_at));
        }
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
        self.parked.len()
    }
}

/// Millionths of a request earned in `elapsed` at `per_second`, saturating.
fn micro_requests_in(elapsed: Duration, per_second: u64) -> u64 {
    u64::try_from(elapsed.as_micros())
        .unwrap_or(u64::MAX)
        .saturating_mul(per_second)
}

#[cfg(test)]
mod tests;
