// SPDX-License-Identifier: AGPL-3.0-only
//! The publish rate of `PublishLinkingBundle` (ADR 0025 §2.6.1 step 6, §2.6.6,
//! card PS-616): a token bucket per source prefix.
//!
//! **One token per publish that got past the cheap checks.** The handler takes
//! the token at step 6 and spends it whatever the later steps answer, so a
//! requester pays for every bundle that costs the node more than a length and
//! time check; the three signatures of step 12 are never reached without a
//! token. Steps 1 to 5 spend none.
//!
//! **The map is bounded (ND5).** Only a bucket that is not full is tracked: a
//! full bucket is the same as no bucket, so a bucket that would be full again
//! is dropped, and at the cap the oldest bucket is evicted, so an attacker with
//! a new IPv6 prefix for every request cannot grow it past the cap. The cap is
//! the one of the request limiter's parked buckets (`--max-incoming-connections`),
//! not a new setting. The residual of the bound: an attacker who controls more
//! distinct prefixes than the cap can make a prefix fall out and get a fresh
//! burst; each such prefix still pays a connection and the per-prefix cap of
//! the live bundles bounds what a burst can hold.
//!
//! **Integer arithmetic.** A bucket holds *units*: one token is
//! [`UNITS_PER_TOKEN`] and every millisecond adds `per_hour` units, so the
//! refill is exact at any rate in the range, never drifts and never rounds.
//! The clock only moves forward here: a step backwards refills nothing and
//! does not rewind the bucket.

use std::collections::HashMap;

use crate::connection_gate::SourcePrefix;

/// Milliseconds in an hour, which is also the units of one token: with
/// `per_hour` units gained per millisecond, one token takes exactly
/// `3 600 000 / per_hour` milliseconds.
const UNITS_PER_TOKEN: u64 = 3_600_000;

/// The least publish rate, per hour (ADR 0025 §2.6.6).
pub const MIN_PER_HOUR: u32 = 1;
/// The greatest publish rate, per hour (ADR 0025 §2.6.6).
pub const MAX_PER_HOUR: u32 = 60;
/// The least burst (ADR 0025 §2.6.6).
pub const MIN_BURST: u32 = 1;
/// The greatest burst (ADR 0025 §2.6.6).
pub const MAX_BURST: u32 = 20;
/// The default publish rate, per hour (ADR 0025 §2.6.6, value LV2).
pub const DEFAULT_PER_HOUR: u32 = 10;
/// The default burst (ADR 0025 §2.6.6, value LV2).
pub const DEFAULT_BURST: u32 = 5;

/// Why a publish rate is refused. The text names the flag, so the node can
/// print it as the reason it does not start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PublishRateError {
    /// `--linking-publish-per-hour` is outside 1 to 60.
    #[error("--linking-publish-per-hour must be 1 to 60")]
    PerHourOutOfRange,
    /// `--linking-publish-burst` is outside 1 to 20.
    #[error("--linking-publish-burst must be 1 to 20")]
    BurstOutOfRange,
    /// The burst is above the hourly rate.
    #[error("--linking-publish-burst must not exceed --linking-publish-per-hour")]
    BurstAboveRate,
}

/// The validated publish rate of one source prefix: `per_hour` tokens an hour,
/// at most `burst` at once after being idle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishRate {
    per_hour: u32,
    burst: u32,
}

impl PublishRate {
    /// A rate of `per_hour` tokens an hour with room for `burst`.
    ///
    /// # Errors
    /// [`PublishRateError`] when `per_hour` is outside 1 to 60, `burst` is
    /// outside 1 to 20 or `burst` is above `per_hour`.
    pub fn new(per_hour: u32, burst: u32) -> Result<Self, PublishRateError> {
        if !(MIN_PER_HOUR..=MAX_PER_HOUR).contains(&per_hour) {
            return Err(PublishRateError::PerHourOutOfRange);
        }
        if !(MIN_BURST..=MAX_BURST).contains(&burst) {
            return Err(PublishRateError::BurstOutOfRange);
        }
        if burst > per_hour {
            return Err(PublishRateError::BurstAboveRate);
        }
        Ok(Self { per_hour, burst })
    }

    /// Tokens an hour.
    #[must_use]
    pub const fn per_hour(self) -> u32 {
        self.per_hour
    }

    /// Tokens a prefix may spend at once after being idle.
    #[must_use]
    pub const fn burst(self) -> u32 {
        self.burst
    }

    /// What a full bucket holds, in units.
    fn capacity(self) -> u64 {
        u64::from(self.burst) * UNITS_PER_TOKEN
    }

    /// Units gained in `elapsed_ms` milliseconds.
    fn gain(self, elapsed_ms: u64) -> u64 {
        elapsed_ms.saturating_mul(u64::from(self.per_hour))
    }
}

impl Default for PublishRate {
    /// 10 an hour, burst 5 (ADR 0025 §2.6.6).
    fn default() -> Self {
        Self {
            per_hour: DEFAULT_PER_HOUR,
            burst: DEFAULT_BURST,
        }
    }
}

/// One tracked bucket: what it held at `refreshed_ms`.
#[derive(Clone, Copy)]
struct Bucket {
    units: u64,
    refreshed_ms: u64,
}

impl Bucket {
    /// The bucket brought up to `now_ms`. The clock never rewinds it.
    fn at(self, rate: PublishRate, now_ms: u64) -> Self {
        let elapsed_ms = now_ms.saturating_sub(self.refreshed_ms);
        Self {
            units: self
                .units
                .saturating_add(rate.gain(elapsed_ms))
                .min(rate.capacity()),
            refreshed_ms: self.refreshed_ms.max(now_ms),
        }
    }

    /// The millisecond at which this bucket holds the burst again.
    fn full_at_ms(self, rate: PublishRate) -> u64 {
        let missing = rate.capacity().saturating_sub(self.units);
        self.refreshed_ms
            .saturating_add(missing.div_ceil(u64::from(rate.per_hour)))
    }
}

/// The publish buckets of one node, one per source prefix that has spent a
/// token lately. See the module documentation for the bound.
pub struct PublishRates {
    rate: PublishRate,
    cap: usize,
    buckets: HashMap<SourcePrefix, Bucket>,
    /// A lower bound of the earliest moment a tracked bucket is full again, so
    /// a sweep with nothing due costs one comparison.
    next_full_ms: u64,
}

impl PublishRates {
    /// No bucket tracked, at most `cap` of them (a cap of `0` is read as `1`,
    /// so a token that was spent is always remembered).
    #[must_use]
    pub fn new(rate: PublishRate, cap: usize) -> Self {
        Self {
            rate,
            cap: cap.max(1),
            buckets: HashMap::new(),
            next_full_ms: u64::MAX,
        }
    }

    /// Takes one token of `prefix` at `now_ms`: `true` when it had one. A
    /// refusal spends and delays nothing.
    pub fn take(&mut self, prefix: SourcePrefix, now_ms: u64) -> bool {
        self.sweep(now_ms);
        let current = self.buckets.get(&prefix).map_or(
            Bucket {
                units: self.rate.capacity(),
                refreshed_ms: now_ms,
            },
            |bucket| bucket.at(self.rate, now_ms),
        );
        let (bucket, taken) = match current.units.checked_sub(UNITS_PER_TOKEN) {
            Some(units) => (Bucket { units, ..current }, true),
            None => (current, false),
        };
        self.track(prefix, bucket);
        taken
    }

    /// Drops every bucket that holds the burst again at `now_ms`: a full
    /// bucket is the same as no bucket.
    pub fn sweep(&mut self, now_ms: u64) {
        if now_ms < self.next_full_ms {
            return;
        }
        let rate = self.rate;
        // Asked of the bucket itself, not of `full_at_ms`: that one saturates
        // at the end of time, where "full at `u64::MAX`" must not read as
        // "full now".
        self.buckets
            .retain(|_, bucket| bucket.at(rate, now_ms).units < rate.capacity());
        self.next_full_ms = self
            .buckets
            .values()
            .map(|bucket| bucket.full_at_ms(rate))
            .min()
            .unwrap_or(u64::MAX);
    }

    /// How many buckets are tracked: never more than the cap.
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.buckets.len()
    }

    /// Stores `bucket`, first evicting the oldest one when a new prefix would
    /// pass the cap (ND5).
    fn track(&mut self, prefix: SourcePrefix, bucket: Bucket) {
        if !self.buckets.contains_key(&prefix) && self.buckets.len() >= self.cap {
            self.evict_oldest();
        }
        self.next_full_ms = self.next_full_ms.min(bucket.full_at_ms(self.rate));
        self.buckets.insert(prefix, bucket);
    }

    /// Removes the bucket that was refreshed longest ago. The scan is bounded
    /// by the cap.
    fn evict_oldest(&mut self) {
        let oldest = self
            .buckets
            .iter()
            .min_by_key(|(_, bucket)| bucket.refreshed_ms)
            .map(|(prefix, _)| *prefix);
        if let Some(prefix) = oldest {
            self.buckets.remove(&prefix);
        }
    }
}
