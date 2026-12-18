// SPDX-License-Identifier: AGPL-3.0-only
//! The intro limiter: the three buckets that gate `ReserveIntro` (ADR 0021 section
//! 2.7): a token bucket per requester (source prefix) and target queue (10 an hour,
//! burst 5), a sliding hour per target queue over all requesters (200 tickets), and a
//! token bucket per source prefix over all targets (100 an hour, burst 20). A native
//! IPv6 requester has the two buckets at its base prefix, its `/48` (the same shape) and
//! its `/32` (four times the burst and the hourly rate, each at most the greatest value of
//! its setting); every other requester has the base buckets alone (ADR 0021 section 2.0,
//! "IPv6 levels").
//!
//! **Every bucket at every level is checked before any is charged**
//! ([`IntroLimiter::allows`], then [`IntroLimiter::charge`]), so a requester over one limit
//! cannot burn the others. Memory only; a restart starts every level full.
//!
//! **The state is bounded without a knob.** An entry is created only by a charge, and
//! a charge only follows a ticket for a queue the node is custodian of; a full bucket
//! is dropped at its level, and so is a window that holds nothing of the last hour.
//!
//! The arithmetic is in integers, so a long-lived bucket never drifts.

use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, SystemTime},
};

use pigeon_proto::mailbox_v1::IntroQueueKey;

use super::limits::{
    IntroRates, PREFIX_BURST_RANGE, PREFIX_PER_HOUR_RANGE, REQUESTER_BURST_RANGE,
    REQUESTER_PER_HOUR_RANGE,
};
use crate::{
    connection_gate::{Level, LevelCaps, SourceKeys, SourceLevels},
    millis::duration_millis,
};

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
    /// The shape of the bucket at each level, from the base burst and hourly rate: the base
    /// shape at the base and the `/48`, four times each at the `/32`, at most the greatest
    /// value of the setting (the level rule of ADR 0021 section 2.0, "IPv6 levels").
    fn per_level(
        burst: u32,
        burst_ceiling: u32,
        per_hour: u32,
        per_hour_ceiling: u32,
    ) -> [Self; 3] {
        let burst = LevelCaps::within_range(u64::from(burst), u64::from(burst_ceiling));
        let per_hour = LevelCaps::within_range(u64::from(per_hour), u64::from(per_hour_ceiling));
        Level::ALL.map(|level| Self {
            capacity: burst.of(level) * UNITS_PER_TICKET,
            per_hour: per_hour.of(level),
        })
    }

    /// `bucket` brought up to date at `now`; `None` is a full bucket.
    fn refreshed(self, bucket: Option<&Bucket>, now: SystemTime) -> Bucket {
        let Some(bucket) = bucket else {
            return Bucket {
                units: self.capacity,
                refreshed_at: now,
            };
        };
        let milliseconds = duration_millis(since(now, bucket.refreshed_at));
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

    /// `Ok` when the bucket holds a ticket, else the level that refuses.
    fn has_ticket(
        self,
        level: Level,
        bucket: Option<&Bucket>,
        now: SystemTime,
    ) -> Result<(), Level> {
        if self.refreshed(bucket, now).units >= UNITS_PER_TICKET {
            Ok(())
        } else {
            Err(level)
        }
    }

    /// The bucket after one ticket was spent at `now`.
    fn spent(self, bucket: Option<&Bucket>, now: SystemTime) -> Bucket {
        let mut bucket = self.refreshed(bucket, now);
        bucket.units = bucket.units.saturating_sub(UNITS_PER_TICKET);
        bucket
    }

    fn is_full(self, bucket: &Bucket, now: SystemTime) -> bool {
        self.refreshed(Some(bucket), now).units >= self.capacity
    }
}

/// The three buckets, with their state.
pub struct IntroLimiter {
    requester_shapes: [BucketShape; 3],
    prefix_shapes: [BucketShape; 3],
    target_per_hour: usize,
    /// The buckets of the requester and target queue, per target and per level of the source.
    per_requester_target: HashMap<IntroQueueKey, SourceLevels<Option<Bucket>>>,
    /// The buckets of the source over all targets, per level.
    per_prefix: SourceLevels<Option<Bucket>>,
    per_target: HashMap<IntroQueueKey, VecDeque<SystemTime>>,
    last_sweep: Option<SystemTime>,
}

impl IntroLimiter {
    /// A limiter with no state, under `rates`.
    #[must_use]
    pub fn new(rates: &IntroRates) -> Self {
        Self {
            requester_shapes: BucketShape::per_level(
                rates.requester_burst.get(),
                *REQUESTER_BURST_RANGE.end(),
                rates.requester_per_hour.get(),
                *REQUESTER_PER_HOUR_RANGE.end(),
            ),
            prefix_shapes: BucketShape::per_level(
                rates.prefix_burst.get(),
                *PREFIX_BURST_RANGE.end(),
                rates.prefix_per_hour.get(),
                *PREFIX_PER_HOUR_RANGE.end(),
            ),
            target_per_hour: usize::try_from(rates.target_per_hour.get()).unwrap_or(usize::MAX),
            per_requester_target: HashMap::new(),
            per_prefix: SourceLevels::default(),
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

    /// Whether a ticket for `target` may be issued to `requester` at `now`: every bucket of
    /// the requester at every level holds a ticket, and the target is below its hour. Charges
    /// nothing.
    #[must_use]
    pub fn allows(&self, requester: SourceKeys, target: &IntroQueueKey, now: SystemTime) -> bool {
        let source = Some(requester);
        let requester_shapes = self.requester_shapes;
        let prefix_shapes = self.prefix_shapes;
        let for_target_has_ticket =
            self.per_requester_target
                .get(target)
                .map_or(Ok(()), |levels| {
                    levels.check(source, |level, held| {
                        requester_shapes[level.index()].has_ticket(level, held.as_ref(), now)
                    })
                });
        for_target_has_ticket.is_ok()
            && self.issued_to_target(target, now) < self.target_per_hour
            && self
                .per_prefix
                .check(source, |level, held| {
                    prefix_shapes[level.index()].has_ticket(level, held.as_ref(), now)
                })
                .is_ok()
    }

    /// Records that a ticket for `target` was issued to `requester` at `now`.
    /// Call it only after [`IntroLimiter::allows`].
    pub fn charge(&mut self, requester: SourceKeys, target: &IntroQueueKey, now: SystemTime) {
        self.sweep(now);
        let source = Some(requester);
        let (requester_shapes, prefix_shapes) = (self.requester_shapes, self.prefix_shapes);
        self.per_requester_target
            .entry(*target)
            .or_default()
            .charge(source, |level, held| {
                *held = Some(requester_shapes[level.index()].spent(held.as_ref(), now));
            });
        self.per_prefix.charge(source, |level, held| {
            *held = Some(prefix_shapes[level.index()].spent(held.as_ref(), now));
        });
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
        let (requester_shapes, prefix_shapes) = (self.requester_shapes, self.prefix_shapes);
        self.per_requester_target.retain(|_, levels| {
            levels.retain(|level, held| {
                held.as_ref()
                    .is_some_and(|bucket| !requester_shapes[level.index()].is_full(bucket, now))
            });
            !levels.is_empty()
        });
        self.per_prefix.retain(|level, held| {
            held.as_ref()
                .is_some_and(|bucket| !prefix_shapes[level.index()].is_full(bucket, now))
        });
        self.per_target.retain(|_, window| {
            window.retain(|at| since(now, *at) < TARGET_WINDOW);
            !window.is_empty()
        });
    }

    /// How many buckets and windows are held, for the tests of the bound.
    #[must_use]
    pub fn entries(&self) -> usize {
        self.level_entries().iter().sum::<usize>() + self.per_target.len()
    }

    /// How many buckets of the requester and of the source each level holds, in the order base,
    /// `/48`, `/32`.
    #[must_use]
    pub fn level_entries(&self) -> [usize; 3] {
        let mut sizes = self.per_prefix.entries();
        for levels in self.per_requester_target.values() {
            for (total, held) in sizes.iter_mut().zip(levels.entries()) {
                *total += held;
            }
        }
        sizes
    }
}

/// The burst (in tickets) and the hourly rate of the bucket at each level (tests).
#[cfg(test)]
pub(super) fn shapes_for_tests(
    burst: u32,
    burst_ceiling: u32,
    per_hour: u32,
    per_hour_ceiling: u32,
) -> [(u64, u64); 3] {
    BucketShape::per_level(burst, burst_ceiling, per_hour, per_hour_ceiling)
        .map(|shape| (shape.capacity / UNITS_PER_TICKET, shape.per_hour))
}
