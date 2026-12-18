// SPDX-License-Identifier: AGPL-3.0-only
//! How fast one-time prekeys are handed out (ADR 0014 section 2.7): a token bucket per
//! requester and target device, and a sliding hour per target device. A native IPv6
//! requester has a bucket at its base prefix, at its `/48` (the same shape) and at its `/32`
//! (four times the burst and the hourly rate, each at most the greatest value of its setting);
//! every other requester has the base bucket alone (ADR 0021 section 2.0, "IPv6 levels").
//! Memory only; a restart starts every level full.
//!
//! **Every bucket at every level and the target's hour are checked before any is charged**
//! ([`PrekeyRateLimiter::allows`], then [`PrekeyRateLimiter::charge`]), so a requester over
//! its own limit cannot burn the target's budget, and nothing is charged for a bundle served
//! without a one-time prekey.
//!
//! **The state is bounded without a knob.** A bucket exists only after it handed out a
//! key and is dropped once full again; a target's window exists only while it holds a
//! timestamp of the last hour. Each entry is paid for with a real prekey of a pool.
//! The arithmetic is in integers, so a long-lived bucket never drifts.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use pigeon_crypto::device::DeviceId;
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;

use super::limits::{PrekeyLimits, REQUESTER_BURST_RANGE, REQUESTER_PER_HOUR_RANGE};
use crate::{
    connection_gate::{Level, LevelCaps, SourceKeys, SourceLevels},
    millis::duration_millis,
};

/// Milliseconds in an hour: the units of one key, so that gaining `per_hour`
/// units per millisecond regains `per_hour` keys per hour.
const UNITS_PER_KEY: u64 = 3_600_000;

/// The window of the per-target limit (ADR 0014 section 2.7: 3 600 s).
const TARGET_WINDOW: Duration = Duration::from_secs(3_600);

/// How often the tables are swept for entries that carry no information. Only
/// memory depends on it, never an answer.
const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// One device of one account: what a one-time prekey is handed out for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TargetDevice {
    /// The account.
    pub account_id: [u8; ACCOUNT_ID_BYTES],
    /// The device id.
    pub device_id: DeviceId,
}

/// The bucket of one requester for one target.
#[derive(Clone, Copy)]
struct Bucket {
    units: u64,
    refreshed_at: Instant,
}

/// The two numbers of a bucket, copied out so that a table can be swept while
/// they are used.
#[derive(Clone, Copy)]
struct BucketRates {
    capacity: u64,
    per_hour: u64,
}

impl BucketRates {
    /// The rates at each level, from the base burst and hourly rate of the requester: the base
    /// rates at the base and the `/48`, four times each at the `/32`, at most the greatest
    /// value of the setting (the level rule of ADR 0021 section 2.0, "IPv6 levels").
    fn per_level(limits: &PrekeyLimits) -> [Self; 3] {
        let burst = LevelCaps::within_range(
            u64::from(limits.requester_burst().get()),
            u64::from(*REQUESTER_BURST_RANGE.end()),
        );
        let per_hour = LevelCaps::within_range(
            u64::from(limits.requester_per_hour().get()),
            u64::from(*REQUESTER_PER_HOUR_RANGE.end()),
        );
        Level::ALL.map(|level| Self {
            capacity: burst.of(level) * UNITS_PER_KEY,
            per_hour: per_hour.of(level),
        })
    }

    /// `bucket` brought up to date at `now`; `None` is a full bucket. `now`
    /// going backwards gains nothing.
    fn refreshed(self, bucket: Option<&Bucket>, now: Instant) -> Bucket {
        let Some(bucket) = bucket else {
            return Bucket {
                units: self.capacity,
                refreshed_at: now,
            };
        };
        let elapsed = now.saturating_duration_since(bucket.refreshed_at);
        let whole_milliseconds = duration_millis(elapsed);
        let units = bucket
            .units
            .saturating_add(whole_milliseconds.saturating_mul(self.per_hour));
        if units >= self.capacity {
            return Bucket {
                units: self.capacity,
                refreshed_at: now.max(bucket.refreshed_at),
            };
        }
        // Advance by whole milliseconds only: the rest is not lost.
        Bucket {
            units,
            refreshed_at: bucket.refreshed_at + Duration::from_millis(whole_milliseconds),
        }
    }

    fn is_full(self, bucket: &Bucket, now: Instant) -> bool {
        self.refreshed(Some(bucket), now).units >= self.capacity
    }
}

/// The two limits, with their state.
pub struct PrekeyRateLimiter {
    limits: PrekeyLimits,
    rates: [BucketRates; 3],
    /// The buckets of the requester, per target device and per level of the source.
    buckets: HashMap<TargetDevice, SourceLevels<Option<Bucket>>>,
    windows: HashMap<TargetDevice, VecDeque<Instant>>,
    last_sweep: Option<Instant>,
}

impl PrekeyRateLimiter {
    /// A limiter with no state, under `limits`.
    #[must_use]
    pub fn new(limits: PrekeyLimits) -> Self {
        Self {
            rates: BucketRates::per_level(&limits),
            limits,
            buckets: HashMap::new(),
            windows: HashMap::new(),
            last_sweep: None,
        }
    }

    /// How many keys of `target` were handed out in the hour before `now`.
    fn handed_out_in_window(&self, target: &TargetDevice, now: Instant) -> usize {
        self.windows.get(target).map_or(0, |window| {
            window
                .iter()
                .filter(|at| now.saturating_duration_since(**at) < TARGET_WINDOW)
                .count()
        })
    }

    /// Whether a one-time prekey of `target` may be handed out to `requester`
    /// at `now`: the requester has a key in its bucket at every level and the target is below
    /// its hourly limit. Charges nothing.
    #[must_use]
    pub fn allows(&self, requester: SourceKeys, target: &TargetDevice, now: Instant) -> bool {
        let rates = self.rates;
        let has_key = |level: Level, held: Option<Bucket>| {
            if rates[level.index()].refreshed(held.as_ref(), now).units >= UNITS_PER_KEY {
                Ok(())
            } else {
                Err(level)
            }
        };
        let requester_has_keys = self
            .buckets
            .get(target)
            .map_or(Ok(()), |levels| levels.check(Some(requester), has_key));
        let target_limit = usize::try_from(self.limits.target_per_hour().get()).unwrap_or(0);
        requester_has_keys.is_ok() && self.handed_out_in_window(target, now) < target_limit
    }

    /// Records that a one-time prekey of `target` was handed out to
    /// `requester` at `now`. Call it only after [`PrekeyRateLimiter::allows`]
    /// and after the key was really taken from the pool.
    pub fn charge(&mut self, requester: SourceKeys, target: &TargetDevice, now: Instant) {
        self.sweep(now);
        let rates = self.rates;
        self.buckets
            .entry(*target)
            .or_default()
            .charge(Some(requester), |level, held| {
                let mut bucket = rates[level.index()].refreshed(held.as_ref(), now);
                bucket.units = bucket.units.saturating_sub(UNITS_PER_KEY);
                *held = Some(bucket);
            });
        let window = self.windows.entry(*target).or_default();
        window.retain(|at| now.saturating_duration_since(*at) < TARGET_WINDOW);
        window.push_back(now);
    }

    /// Drops the buckets that are full again, at every level, and the windows that hold nothing
    /// of the last hour, at most once per [`SWEEP_INTERVAL`].
    fn sweep(&mut self, now: Instant) {
        if self
            .last_sweep
            .is_some_and(|at| now.saturating_duration_since(at) < SWEEP_INTERVAL)
        {
            return;
        }
        self.last_sweep = Some(now);
        let rates = self.rates;
        self.buckets.retain(|_, levels| {
            levels.retain(|level, held| {
                held.as_ref()
                    .is_some_and(|bucket| !rates[level.index()].is_full(bucket, now))
            });
            !levels.is_empty()
        });
        self.windows.retain(|_, window| {
            window.retain(|at| now.saturating_duration_since(*at) < TARGET_WINDOW);
            !window.is_empty()
        });
    }

    /// How many buckets and windows are held: for the tests of the bound.
    #[cfg(test)]
    pub(super) fn entries(&self) -> (usize, usize) {
        (self.level_entries().iter().sum(), self.windows.len())
    }

    /// How many buckets each level holds, in the order base, `/48`, `/32` (tests).
    #[cfg(test)]
    pub(super) fn level_entries(&self) -> [usize; 3] {
        let mut sizes = [0; 3];
        for levels in self.buckets.values() {
            for (total, held) in sizes.iter_mut().zip(levels.entries()) {
                *total += held;
            }
        }
        sizes
    }
}

/// The burst (in keys) and the hourly rate of the bucket at each level (tests).
#[cfg(test)]
pub(super) fn rates_for_tests(limits: &PrekeyLimits) -> [(u64, u64); 3] {
    BucketRates::per_level(limits).map(|rates| (rates.capacity / UNITS_PER_KEY, rates.per_hour))
}
