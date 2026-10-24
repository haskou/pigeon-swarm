// SPDX-License-Identifier: AGPL-3.0-only
//! How fast one-time prekeys are handed out (ADR 0014 section 2.7, user
//! decision 2026-10-24): a token bucket per requester and target device, and a
//! sliding hour per target device. Memory only; a restart resets it.
//!
//! **Both limits are checked before either is charged** ([`PrekeyRateLimiter::allows`],
//! then [`PrekeyRateLimiter::charge`]), so a requester over its own limit cannot
//! burn the target's budget, and nothing is charged for a bundle served without
//! a one-time prekey.
//!
//! **The state is bounded without a knob.** A bucket exists only after it
//! handed out a key and is dropped once full again (a full bucket carries no
//! information); a target's window exists only while it holds a timestamp of the
//! last hour. Each entry is paid for with a real prekey of a pool.
//!
//! The arithmetic is in integers, in units of 1/3 600 000 of a key: a bucket
//! gains `per_hour` units every millisecond, so a key is regained after exactly
//! `3 600 s / per_hour` and a long-lived bucket never drifts.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use pigeon_crypto::device::DeviceId;
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;

use super::limits::PrekeyLimits;
use crate::connection_gate::SourcePrefix;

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
        let whole_milliseconds = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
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
    buckets: HashMap<(SourcePrefix, TargetDevice), Bucket>,
    windows: HashMap<TargetDevice, VecDeque<Instant>>,
    last_sweep: Option<Instant>,
}

impl PrekeyRateLimiter {
    /// A limiter with no state, under `limits`.
    #[must_use]
    pub fn new(limits: PrekeyLimits) -> Self {
        Self {
            limits,
            buckets: HashMap::new(),
            windows: HashMap::new(),
            last_sweep: None,
        }
    }

    fn rates(&self) -> BucketRates {
        BucketRates {
            capacity: u64::from(self.limits.requester_burst().get()) * UNITS_PER_KEY,
            per_hour: u64::from(self.limits.requester_per_hour().get()),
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
    /// at `now`: the requester has a key in its bucket and the target is below
    /// its hourly limit. Charges nothing.
    #[must_use]
    pub fn allows(&self, requester: SourcePrefix, target: &TargetDevice, now: Instant) -> bool {
        let bucket = self
            .rates()
            .refreshed(self.buckets.get(&(requester, *target)), now);
        let target_limit = usize::try_from(self.limits.target_per_hour().get()).unwrap_or(0);
        bucket.units >= UNITS_PER_KEY && self.handed_out_in_window(target, now) < target_limit
    }

    /// Records that a one-time prekey of `target` was handed out to
    /// `requester` at `now`. Call it only after [`PrekeyRateLimiter::allows`]
    /// and after the key was really taken from the pool.
    pub fn charge(&mut self, requester: SourcePrefix, target: &TargetDevice, now: Instant) {
        self.sweep(now);
        let mut bucket = self
            .rates()
            .refreshed(self.buckets.get(&(requester, *target)), now);
        bucket.units = bucket.units.saturating_sub(UNITS_PER_KEY);
        self.buckets.insert((requester, *target), bucket);
        let window = self.windows.entry(*target).or_default();
        window.retain(|at| now.saturating_duration_since(*at) < TARGET_WINDOW);
        window.push_back(now);
    }

    /// Drops the buckets that are full again and the windows that hold nothing
    /// of the last hour, at most once per [`SWEEP_INTERVAL`].
    fn sweep(&mut self, now: Instant) {
        if self
            .last_sweep
            .is_some_and(|at| now.saturating_duration_since(at) < SWEEP_INTERVAL)
        {
            return;
        }
        self.last_sweep = Some(now);
        let rates = self.rates();
        self.buckets.retain(|_, bucket| !rates.is_full(bucket, now));
        self.windows.retain(|_, window| {
            window.retain(|at| now.saturating_duration_since(*at) < TARGET_WINDOW);
            !window.is_empty()
        });
    }

    /// How many buckets and windows are held: for the tests of the bound.
    #[cfg(test)]
    pub(super) fn entries(&self) -> (usize, usize) {
        (self.buckets.len(), self.windows.len())
    }
}
