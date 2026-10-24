// SPDX-License-Identifier: AGPL-3.0-only
//! The intro limiter: the three buckets that gate `ReserveIntro` (ADR 0021
//! section 2.7, user decisions 2026-10-24, Q1 and Q7).
//!
//! 1. A token bucket per requester (source prefix) and target queue: 10 an
//!    hour with a burst of 5.
//! 2. A sliding hour per target queue over all requesters: 200 tickets.
//! 3. A token bucket per source prefix over all targets: 100 an hour with a
//!    burst of 20.
//!
//! **All three are checked before any is charged** ([`IntroLimiter::allows`],
//! then [`IntroLimiter::charge`]), so a requester over one limit cannot burn
//! the others. Memory only; a restart resets it.
//!
//! **The state is bounded without a knob.** An entry is created only by a
//! charge, and a charge only follows a ticket for a queue that the node is
//! custodian of; a bucket is dropped once full again (a full bucket carries no
//! information) and a window once it holds nothing of the last hour.
//!
//! The arithmetic is in integers, in units of 1/3 600 000 of a ticket: a
//! bucket gains `per_hour` units every millisecond, so a long-lived bucket
//! never drifts.

use std::{
    collections::{HashMap, VecDeque},
    hash::Hash,
    time::{Duration, SystemTime},
};

use pigeon_proto::mailbox_v1::IntroQueueKey;

use super::limits::IntroRates;
use crate::connection_gate::SourcePrefix;

/// Milliseconds in an hour: the units of one ticket.
const UNITS_PER_TICKET: u64 = 3_600_000;

/// The window of the per-target limit (3 600 s).
const TARGET_WINDOW: Duration = Duration::from_secs(3_600);

/// How often the tables are swept for entries that carry no information. Only
/// memory depends on it, never an answer.
const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// Time from `earlier` to `now`; zero when the clock went backwards.
fn since(now: SystemTime, earlier: SystemTime) -> Duration {
    now.duration_since(earlier).unwrap_or_default()
}

#[derive(Clone, Copy)]
struct Bucket {
    units: u64,
    refreshed_at: SystemTime,
}

/// One bucket shape: how much it holds when full and how fast it refills.
#[derive(Clone, Copy)]
struct BucketShape {
    capacity: u64,
    per_hour: u64,
}

impl BucketShape {
    /// `bucket` brought up to date at `now`; `None` is a full bucket.
    fn refreshed(self, bucket: Option<&Bucket>, now: SystemTime) -> Bucket {
        let Some(bucket) = bucket else {
            return Bucket {
                units: self.capacity,
                refreshed_at: now,
            };
        };
        let milliseconds =
            u64::try_from(since(now, bucket.refreshed_at).as_millis()).unwrap_or(u64::MAX);
        let units = bucket
            .units
            .saturating_add(milliseconds.saturating_mul(self.per_hour));
        if units >= self.capacity {
            return Bucket {
                units: self.capacity,
                refreshed_at: now.max(bucket.refreshed_at),
            };
        }
        // Advance by whole milliseconds only: the rest is not lost.
        Bucket {
            units,
            refreshed_at: bucket.refreshed_at + Duration::from_millis(milliseconds),
        }
    }

    fn has_ticket(self, bucket: Option<&Bucket>, now: SystemTime) -> bool {
        self.refreshed(bucket, now).units >= UNITS_PER_TICKET
    }

    fn spend<K: Eq + Hash>(self, buckets: &mut HashMap<K, Bucket>, key: K, now: SystemTime) {
        let mut bucket = self.refreshed(buckets.get(&key), now);
        bucket.units = bucket.units.saturating_sub(UNITS_PER_TICKET);
        buckets.insert(key, bucket);
    }

    fn sweep<K>(self, buckets: &mut HashMap<K, Bucket>, now: SystemTime) {
        buckets.retain(|_, bucket| self.refreshed(Some(bucket), now).units < self.capacity);
    }
}

/// The three buckets, with their state.
pub struct IntroLimiter {
    requester_shape: BucketShape,
    prefix_shape: BucketShape,
    target_per_hour: usize,
    per_requester_target: HashMap<(SourcePrefix, IntroQueueKey), Bucket>,
    per_prefix: HashMap<SourcePrefix, Bucket>,
    per_target: HashMap<IntroQueueKey, VecDeque<SystemTime>>,
    last_sweep: Option<SystemTime>,
}

impl IntroLimiter {
    /// A limiter with no state, under `rates`.
    #[must_use]
    pub fn new(rates: &IntroRates) -> Self {
        Self {
            requester_shape: BucketShape {
                capacity: u64::from(rates.requester_burst.get()) * UNITS_PER_TICKET,
                per_hour: u64::from(rates.requester_per_hour.get()),
            },
            prefix_shape: BucketShape {
                capacity: u64::from(rates.prefix_burst.get()) * UNITS_PER_TICKET,
                per_hour: u64::from(rates.prefix_per_hour.get()),
            },
            target_per_hour: usize::try_from(rates.target_per_hour.get()).unwrap_or(usize::MAX),
            per_requester_target: HashMap::new(),
            per_prefix: HashMap::new(),
            per_target: HashMap::new(),
            last_sweep: None,
        }
    }

    fn issued_to_target(&self, target: &IntroQueueKey, now: SystemTime) -> usize {
        self.per_target.get(target).map_or(0, |window| {
            window
                .iter()
                .filter(|at| since(now, **at) < TARGET_WINDOW)
                .count()
        })
    }

    /// Whether a ticket for `target` may be issued to `requester` at `now`:
    /// all three buckets hold a ticket. Charges nothing.
    #[must_use]
    pub fn allows(&self, requester: SourcePrefix, target: &IntroQueueKey, now: SystemTime) -> bool {
        self.requester_shape
            .has_ticket(self.per_requester_target.get(&(requester, *target)), now)
            && self.issued_to_target(target, now) < self.target_per_hour
            && self
                .prefix_shape
                .has_ticket(self.per_prefix.get(&requester), now)
    }

    /// Records that a ticket for `target` was issued to `requester` at `now`.
    /// Call it only after [`IntroLimiter::allows`].
    pub fn charge(&mut self, requester: SourcePrefix, target: &IntroQueueKey, now: SystemTime) {
        self.sweep(now);
        self.requester_shape
            .spend(&mut self.per_requester_target, (requester, *target), now);
        self.prefix_shape
            .spend(&mut self.per_prefix, requester, now);
        let window = self.per_target.entry(*target).or_default();
        window.retain(|at| since(now, *at) < TARGET_WINDOW);
        window.push_back(now);
    }

    fn sweep(&mut self, now: SystemTime) {
        if self
            .last_sweep
            .is_some_and(|at| since(now, at) < SWEEP_INTERVAL)
        {
            return;
        }
        self.last_sweep = Some(now);
        self.requester_shape
            .sweep(&mut self.per_requester_target, now);
        self.prefix_shape.sweep(&mut self.per_prefix, now);
        self.per_target.retain(|_, window| {
            window.retain(|at| since(now, *at) < TARGET_WINDOW);
            !window.is_empty()
        });
    }

    /// How many buckets and windows are held, for the tests of the bound.
    #[must_use]
    pub fn entries(&self) -> usize {
        self.per_requester_target.len() + self.per_prefix.len() + self.per_target.len()
    }
}
