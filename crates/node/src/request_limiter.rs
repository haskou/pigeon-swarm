// SPDX-License-Identifier: AGPL-3.0-only
//! How fast one connection may send mailbox requests (spec §4.5, "request limits per device
//! and per peer"). A token bucket per connection holds up to `burst` requests, gains
//! `per_second` every second, and one request spends one. A request that finds it empty is
//! not served and costs no store access or signature check.
//!
//! **Reconnecting does not refill the bucket.** A closed connection parks its bucket under its
//! source prefix until it would be full again, and the next connection from that prefix takes
//! it. Over `t`, a prefix with `k` connection slots is served at most `k x (burst + rate x t)`
//! requests, however it reconnects.
//!
//! **The parked buckets are bounded** (`--max-incoming-per-prefix` per prefix and per `/48`,
//! four times that per `/32` and at most half of `--max-parked-request-buckets`, which bounds
//! all of them), so reconnect churn cannot become a memory attack and one IPv6 allocation
//! that rotates its `/56` prefixes keeps no more than the share of its `/48`.
//! Dropping one that is not full withholds the burst, so a prefix with no parked bucket then
//! opens *empty*: eviction is not a reset. A drop at the total or at a prefix share withholds
//! it from every source (`withheld_until`); a drop at a `/48` or `/32` cap, from that `/48` or
//! `/32` alone. A connection we dialed has no prefix and starts
//! full. The residual of a store held at its total is in spec §4.5.

mod parked;

use std::{
    collections::HashMap,
    num::NonZeroU32,
    time::{Duration, Instant},
};

use libp2p::swarm::ConnectionId;

use crate::connection_gate::SourceKeys;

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
    source: Option<SourceKeys>,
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
    pub fn open(&mut self, connection: ConnectionId, source: Option<SourceKeys>, now: Instant) {
        let bucket = match source {
            Some(keys) => self.bucket_of_prefix(keys, now),
            None => self.full_bucket(now),
        };
        self.open.insert(connection, Tracked { bucket, source });
    }

    /// The bucket a new connection from `prefix` starts with. Parked buckets
    /// that are full again are removed first, so they cannot hold the store at
    /// its total, and the parked bucket of the prefix is taken before the
    /// store-wide rules apply: its prefix already paid for it.
    fn bucket_of_prefix(&mut self, source: SourceKeys, now: Instant) -> Bucket {
        self.parked.purge_through(now);
        if let Some(parked) = self.parked.take(&source.base) {
            return self.refreshed(parked, now);
        }
        if self.burst_is_withheld(source, now) {
            Self::empty_bucket(now)
        } else {
            self.full_bucket(now)
        }
    }

    /// Whether a prefix without a parked bucket must start empty at `now`: the store is at its
    /// total, a bucket dropped at the total or at a prefix share is not full yet, or one dropped
    /// at the `/48` or `/32` of `source` is not.
    fn burst_is_withheld(&self, source: SourceKeys, now: Instant) -> bool {
        self.parked.is_at_total()
            || self.withheld_until.is_some_and(|until| now < until)
            || self.parked.is_withheld(source, now)
    }

    /// Spends one request of `connection`'s allowance at time `now`. Returns
    /// `false`, and spends nothing, when the connection is over its rate.
    ///
    /// A connection that was never opened (no `open` seen) is refused and
    /// tracked nowhere: a late event of a closed connection must not get a
    /// fresh burst.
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
        let Some(source) = tracked.source else {
            return;
        };
        let bucket = self.refreshed(tracked.bucket, now);
        if bucket.micro_tokens >= self.capacity() {
            return;
        }
        self.parked.purge_through(now);
        let full_at = self.full_at(&bucket);
        if let Some(evicted) = self.parked.park(source, full_at, bucket) {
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
