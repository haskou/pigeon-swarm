// SPDX-License-Identifier: AGPL-3.0-only
//! The publish rate of `PublishLinkingBundle` (ADR 0025 §2.6.1 step 6, §2.6.6): a
//! token bucket per source prefix, at every level the source counts at: a native IPv6
//! source also has a bucket at its `/48` (the base rate) and at its `/32` (four times the
//! burst and the hourly rate, each at most the greatest value of its setting), an IPv4 or
//! folded source one bucket (ADR 0025 §2.6.6, ADR 0021 section 2.0, "IPv6 levels"). Every
//! level is checked before any token is taken, so a refusal takes none.
//!
//! **One token per publish that got past the cheap checks.** The handler takes it at
//! step 6 and spends it whatever the later steps answer; the three signatures of step
//! 12 are never reached without a token. Steps 1 to 5 spend none.
//!
//! **Each table is bounded (ND5).** Only a bucket that is not full is tracked. At the cap
//! a new key is refused rather than admitted by evicting the oldest bucket, which would
//! let an attacker rotating prefixes reset a victim's limit. The cap of every level's table
//! is `--max-incoming-connections`, not a new setting. Memory only: a restart starts every
//! level with full buckets and empty tables.
//!
//! **Integer arithmetic.** A bucket holds *units*: one token is [`UNITS_PER_TOKEN`]
//! and every millisecond adds `per_hour` units, so the refill never drifts. The clock
//! only moves forward: a step backwards refills nothing.

use std::cell::Cell;

use crate::connection_gate::{Level, LevelCaps, SourceKeys, SourceLevels};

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

    /// The rate of the bucket at `level`: the base rate at the base level and at the `/48`,
    /// and at the `/32` four times the burst and the hourly rate, each at most the greatest
    /// value its setting takes (ADR 0025 section 2.6.6, "IPv6 levels").
    pub(super) fn at(self, level: Level) -> Self {
        Self {
            per_hour: LevelCaps::within_range_at(self.per_hour, MAX_PER_HOUR, level),
            burst: LevelCaps::within_range_at(self.burst, MAX_BURST, level),
        }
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

/// The publish buckets of one node, one per source key at every level it has. See the module
/// documentation for the bound.
pub struct PublishRates {
    rate: PublishRate,
    cap: usize,
    buckets: SourceLevels<Option<Bucket>>,
    /// A lower bound of the earliest moment a tracked bucket is full again, so
    /// a sweep with nothing due costs one comparison.
    next_full_ms: u64,
}

impl PublishRates {
    /// No bucket tracked, at most `cap` of them at each level (a cap of `0` is read
    /// as `1`, so a token that was spent is always remembered).
    #[must_use]
    pub fn new(rate: PublishRate, cap: usize) -> Self {
        Self {
            rate,
            cap: cap.max(1),
            buckets: SourceLevels::default(),
            next_full_ms: u64::MAX,
        }
    }

    /// Takes one token of `source` at `now_ms` at every level it counts at: `true` when
    /// every level had one. Every level is checked before any is charged, so a refusal
    /// spends and delays nothing. A key with no bucket at a level that holds `cap` buckets
    /// is refused, after the expired buckets were pruned; a key that has a bucket is always
    /// counted.
    pub fn take(&mut self, source: SourceKeys, now_ms: u64) -> bool {
        self.sweep(now_ms);
        let (rate, cap) = (self.rate, self.cap);
        let sizes = self.buckets.entries();
        let charged = Cell::new([None; 3]);
        let source = Some(source);
        let verdict = |level: Level, held: Option<Bucket>| {
            let level_rate = rate.at(level);
            let current = match held {
                Some(bucket) => bucket.at(level_rate, now_ms),
                // At the cap a new key is refused instead of evicting the oldest bucket, so
                // rotating prefixes cannot reset a victim's limit.
                None if sizes[level.index()] >= cap => return Err(level),
                None => Bucket {
                    units: level_rate.capacity(),
                    refreshed_ms: now_ms,
                },
            };
            let units = current.units.checked_sub(UNITS_PER_TOKEN).ok_or(level)?;
            let mut all = charged.get();
            all[level.index()] = Some(Bucket { units, ..current });
            charged.set(all);
            Ok(())
        };
        let result = self.buckets.try_charge(source, verdict, |level, held| {
            *held = charged.get()[level.index()];
        });
        if result.is_ok() {
            self.next_full_ms = Level::ALL
                .into_iter()
                .filter_map(|level| Some(charged.get()[level.index()]?.full_at_ms(rate.at(level))))
                .fold(self.next_full_ms, u64::min);
        }
        result.is_ok()
    }

    /// Drops every bucket that holds the burst again at `now_ms`, at every level: a full
    /// bucket is the same as no bucket.
    pub fn sweep(&mut self, now_ms: u64) {
        if now_ms < self.next_full_ms {
            return;
        }
        let rate = self.rate;
        let mut next_full_ms = u64::MAX;
        // Asked of the bucket itself, not of `full_at_ms`: that one saturates
        // at the end of time, where "full at `u64::MAX`" must not read as
        // "full now".
        self.buckets.retain(|level, held| {
            let level_rate = rate.at(level);
            let Some(bucket) = held else { return false };
            let keep = bucket.at(level_rate, now_ms).units < level_rate.capacity();
            if keep {
                next_full_ms = next_full_ms.min(bucket.full_at_ms(level_rate));
            }
            keep
        });
        self.next_full_ms = next_full_ms;
    }

    /// How many buckets are tracked at the base level: never more than the cap.
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.buckets.entries()[0]
    }

    /// How many buckets each level tracks, in the order base, `/48`, `/32`: each at most the
    /// cap (tests).
    #[cfg(test)]
    pub(super) fn tracked_at_levels(&self) -> [usize; 3] {
        self.buckets.entries()
    }
}
