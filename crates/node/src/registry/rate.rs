// SPDX-License-Identifier: AGPL-3.0-only
//! How fast one source may send `Register` requests (ADR 0021 section 2.3,
//! spec 4.5): a token bucket per source prefix, at every level the source counts at (a native
//! IPv6 source also at its `/48` with the base rate, and at its `/32` with four times the burst
//! and the hourly rate, each at most the greatest value of its setting; ADR 0021 section 2.0,
//! "IPv6 levels"); every level is checked before a request is taken from any. A `Register` costs a key check, a
//! hash and a signature check on a blocking thread, so the limiter runs on the
//! swarm loop before the job slot: a request over the rate is dropped unanswered.
//!
//! It is charged for every admitted `Register`, a bad signature included: it cannot
//! know the signature is bad without paying for the check. A request the
//! per-connection request bucket already dropped never reaches it, so that bucket
//! stays the per-peer bound. There is no exemption for a `--peer` and no `PeerId` is
//! kept (a client picks its `PeerId` for every connection); a connection with no
//! source prefix is one shared key. A burst of 64 lets one device join every network.
//! Each level's table is bounded (`--max-parked-request-buckets`) and a dropped entry is
//! not a reset (`withheld_until`; the residual is in spec 4.5). Memory only: a restart starts
//! every level with full buckets and empty tables. Per-mailbox commits
//! are bounded by [`MailboxCommitBuckets`]. The arithmetic is in integers.

use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

use crate::connection_gate::{Level, LevelCaps, SourceKeys, SourceLevels, has_key};

mod mailbox_commits;
#[cfg(test)]
pub(crate) use mailbox_commits::advance_clock;
pub(crate) use mailbox_commits::now as commit_clock;
pub use mailbox_commits::{MAILBOX_COMMIT_BURST, MAILBOX_COMMITS_PER_HOUR, MailboxCommitBuckets};

/// Nanoseconds in an hour, which is also the units of one request: with
/// `per_hour` units gained per nanosecond, one request takes exactly
/// `3 600 000 000 000 / per_hour` nanoseconds.
const UNITS_PER_REQUEST: u64 = 3_600_000_000_000;

/// The least `--register-burst-per-prefix`.
pub const MIN_BURST: u32 = 1;
/// The greatest `--register-burst-per-prefix`: sixteen times the default, so an
/// operator can serve a prefix that is a whole site of linking devices.
pub const MAX_BURST: u32 = 1_024;
/// The default `--register-burst-per-prefix`: `MAX_NETWORKS`, one linking device
/// registering a mailbox in every network at once.
pub const DEFAULT_BURST: u32 = 64;
/// The least `--registers-per-hour-per-prefix`.
pub const MIN_PER_HOUR: u32 = 1;
/// The greatest `--registers-per-hour-per-prefix`: one a second.
pub const MAX_PER_HOUR: u32 = 3_600;
/// The default `--registers-per-hour-per-prefix`.
pub const DEFAULT_PER_HOUR: u32 = 60;

/// Minutes in an hour, for a rate that its setting gives by the minute.
pub(crate) const MINUTES_PER_HOUR: u32 = 60;

/// Prefixes that the limiter of the requests to a relay, or to a forwarder, remembers.
pub(crate) const TRACKED_PREFIXES: usize = 4_096;

/// Why a `Register` rate is refused. The text names the flag, so the node can
/// print it as the reason it does not start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RegisterRateError {
    /// `--register-burst-per-prefix` is outside 1 to 1024.
    #[error("--register-burst-per-prefix must be 1 to 1024")]
    BurstOutOfRange,
    /// `--registers-per-hour-per-prefix` is outside 1 to 3600.
    #[error("--registers-per-hour-per-prefix must be 1 to 3600")]
    PerHourOutOfRange,
}

/// The validated `Register` rate of one source prefix: `per_hour` requests an
/// hour, at most `burst` at once after being idle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegisterRate {
    burst: u32,
    per_hour: u32,
}

impl RegisterRate {
    /// A rate of `per_hour` requests an hour with room for `burst`.
    ///
    /// # Errors
    /// [`RegisterRateError`] naming the flag whose value is outside its range.
    pub fn new(burst: u32, per_hour: u32) -> Result<Self, RegisterRateError> {
        if !(MIN_BURST..=MAX_BURST).contains(&burst) {
            return Err(RegisterRateError::BurstOutOfRange);
        }
        if !(MIN_PER_HOUR..=MAX_PER_HOUR).contains(&per_hour) {
            return Err(RegisterRateError::PerHourOutOfRange);
        }
        Ok(Self { burst, per_hour })
    }

    /// Requests a prefix may send at once after being idle.
    #[must_use]
    pub const fn burst(self) -> u32 {
        self.burst
    }

    /// Requests an hour.
    #[must_use]
    pub const fn per_hour(self) -> u32 {
        self.per_hour
    }

    /// The rate of the bucket at `level`: the base rate at the base level and at the `/48`, and
    /// at the `/32` four times the burst and the hourly rate, each at most the greatest value
    /// of its setting (ADR 0021 section 2.3.1).
    fn at(self, level: Level) -> Self {
        Self {
            burst: LevelCaps::within_range_at(self.burst, MAX_BURST, level),
            per_hour: LevelCaps::within_range_at(self.per_hour, MAX_PER_HOUR, level),
        }
    }

    /// What a full bucket holds, in units.
    fn capacity(self) -> u64 {
        // At most 1024 x 3.6e12: no overflow.
        u64::from(self.burst) * UNITS_PER_REQUEST
    }

    /// Units gained in `elapsed`, saturating (a saturated value is capped at
    /// the capacity, which is also the true answer for an elapsed time that
    /// long).
    fn gain(self, elapsed: Duration) -> u64 {
        u64::try_from(elapsed.as_nanos())
            .unwrap_or(u64::MAX)
            .saturating_mul(u64::from(self.per_hour))
    }

    /// `entry` brought up to date at `now`. `now` going backwards refills
    /// nothing and does not rewind the bucket's clock.
    fn refreshed(self, mut entry: Entry, now: Instant) -> Entry {
        let elapsed = now.saturating_duration_since(entry.refreshed_at);
        entry.refreshed_at = entry.refreshed_at.max(now);
        entry.units = entry
            .units
            .saturating_add(self.gain(elapsed))
            .min(self.capacity());
        entry
    }

    /// When `entry` will be full again.
    fn full_at(self, entry: &Entry) -> Instant {
        let missing = self.capacity().saturating_sub(entry.units);
        // `per_hour` units gained per nanosecond.
        let nanos = missing.div_ceil(u64::from(self.per_hour));
        entry.refreshed_at + Duration::from_nanos(nanos)
    }
}

impl Default for RegisterRate {
    /// Burst 64, 60 an hour.
    fn default() -> Self {
        Self {
            burst: DEFAULT_BURST,
            per_hour: DEFAULT_PER_HOUR,
        }
    }
}

/// Where one entry sits in the order index: when it is full again, and a
/// sequence number that makes the key unique.
type Slot = (Instant, u64);

/// One tracked bucket: what it held at `refreshed_at`, and its place in the
/// order index.
#[derive(Clone, Copy)]
struct Entry {
    units: u64,
    refreshed_at: Instant,
    slot: Slot,
}

/// What a request finds at one level: the bucket it would use, whether that bucket is a new
/// one, and whether making it drops the entry that is full again first (the table is at its
/// cap).
#[derive(Clone, Copy)]
struct Plan {
    entry: Entry,
    new: bool,
    drops_first: bool,
}

/// The `Register` buckets of one node, one per source key and level whose bucket is not full.
/// A native IPv6 source has a bucket at its base prefix, its `/48` and its `/32`; every other
/// source has one (ADR 0021 section 2.0, "IPv6 levels"). Each level keeps its own table, its
/// own order index and its own withheld moment, and every table holds at most `cap` entries.
/// See the module documentation.
pub struct RegisterLimiter {
    rate: RegisterRate,
    cap: usize,
    next_sequence: u64,
    entries: SourceLevels<Option<Entry>>,
    /// Every entry under `(full_at, sequence)`, per level, with a source that has its key: the
    /// first key is the entry to drop at the cap, and the entries that are full again are at
    /// the front.
    by_full_at: [BTreeMap<Slot, Option<SourceKeys>>; 3],
    /// The latest moment at which an entry a table dropped would have been full again, per
    /// level. Until then a key without an entry opens empty at that level. Only ever raised
    /// (`max`), so a later, lighter drop cannot shorten it.
    withheld_until: [Option<Instant>; 3],
}

impl RegisterLimiter {
    /// No entry yet, at most `cap` of them at each level (a cap of `0` is read as `1`, so a
    /// request that was charged is always remembered).
    #[must_use]
    pub fn new(rate: RegisterRate, cap: usize) -> Self {
        Self {
            rate,
            cap: cap.max(1),
            next_sequence: 0,
            entries: SourceLevels::default(),
            by_full_at: [BTreeMap::new(), BTreeMap::new(), BTreeMap::new()],
            withheld_until: [None; 3],
        }
    }

    /// Takes one request of `source` at `now` at every level it counts at: `true` when every
    /// level had one, `false` when the request is over the rate and must be dropped. Every
    /// level is checked before any is charged, so a refusal takes a request from no level.
    /// `None` is the one shared key of connections with no source prefix.
    pub fn admit(&mut self, source: Option<SourceKeys>, now: Instant) -> bool {
        // An entry that exists is used even when it is full again: its key already paid for
        // it, and it must not open empty because of a drop of someone else's entry. So the
        // entries of this source are read before the sweep that a new key makes.
        // Only the levels the source has a key at are read, planned and settled: a source with
        // one level (IPv4, folded, or no IP) never touches the table, the order index or the
        // withheld moment of another level.
        let keyed = Level::ALL.map(|level| has_key(source, level));
        let held = Level::ALL.map(|level| self.entries.get_at(source, level));
        if Level::ALL
            .into_iter()
            .any(|level| keyed[level.index()] && held[level.index()].is_none())
        {
            self.sweep(now);
        }
        let plans = Level::ALL
            .map(|level| keyed[level.index()].then(|| self.plan(level, held[level.index()], now)));
        let admitted = self
            .entries
            .check(source, |level, _| {
                let enough =
                    plans[level.index()].is_some_and(|plan| plan.entry.units >= UNITS_PER_REQUEST);
                if enough { Ok(()) } else { Err(level) }
            })
            .is_ok();
        for level in Level::ALL {
            if let Some(plan) = plans[level.index()] {
                self.settle(source, level, plan, admitted);
            }
        }
        admitted
    }

    /// Drops every entry that is full again at `now`, at every level: a full bucket is the
    /// same as no entry, so it must not count towards the cap. Called by the node once a
    /// minute, and on every request of a key without an entry.
    pub fn sweep(&mut self, now: Instant) {
        for level in Level::ALL {
            let index = level.index();
            while let Some((&slot, &source)) = self.by_full_at[index].first_key_value() {
                if slot.0 > now {
                    break;
                }
                self.by_full_at[index].remove(&slot);
                self.entries.remove_at(source, level);
            }
        }
    }

    /// How many entries the base table holds (tests; at most the cap).
    #[must_use]
    pub fn tracked_prefixes(&self) -> usize {
        self.entries.entries()[0]
    }

    /// How many entries each level holds, in the order base, `/48`, `/32` (tests; each at most
    /// the cap).
    #[cfg(test)]
    pub(crate) fn tracked_at_levels(&self) -> [usize; 3] {
        self.entries.entries()
    }

    /// How many entries each level's order index holds (tests): equal to the table of the level.
    #[cfg(test)]
    pub(crate) fn order_index_sizes(&self) -> [usize; 3] {
        self.by_full_at.each_ref().map(BTreeMap::len)
    }

    /// The bucket `source` would use at `level`: its entry brought up to date, or for a key
    /// without one a bucket that is empty while a dropped entry is withheld or the table is at
    /// its cap (making room drops the entry that is full again first, which withholds), and
    /// full otherwise. Changes nothing.
    fn plan(&self, level: Level, held: Option<Entry>, now: Instant) -> Plan {
        let rate = self.rate.at(level);
        if let Some(entry) = held {
            return Plan {
                entry: rate.refreshed(entry, now),
                new: false,
                drops_first: false,
            };
        }
        let drops_first = self.entries.entries()[level.index()] >= self.cap;
        let withheld =
            drops_first || self.withheld_until[level.index()].is_some_and(|until| now < until);
        Plan {
            entry: Entry {
                units: if withheld { 0 } else { rate.capacity() },
                refreshed_at: now,
                // Replaced when the entry is stored.
                slot: (now, 0),
            },
            new: true,
            drops_first,
        }
    }

    /// Applies what a request found at `level`: the entry of the key is brought up to date and,
    /// when the request was `admitted` at every level, charged one request. A new key that
    /// opens full and was refused by another level makes no entry (a full entry is no entry);
    /// a new key that opens empty makes its entry, and the table drops the entry that is full
    /// again first when it is at its cap (dropping is not a reset).
    fn settle(&mut self, source: Option<SourceKeys>, level: Level, plan: Plan, admitted: bool) {
        let index = level.index();
        let rate = self.rate.at(level);
        let opens_empty = plan.new && plan.entry.units == 0;
        if plan.new && !admitted && !opens_empty {
            return;
        }
        if let Some(old) = self.entries.get_at(source, level) {
            self.by_full_at[index].remove(&old.slot);
        }
        if plan.drops_first
            && let Some((slot, dropped)) = self.by_full_at[index].pop_first()
        {
            self.entries.remove_at(dropped, level);
            self.withheld_until[index] = self.withheld_until[index].max(Some(slot.0));
        }
        let mut entry = plan.entry;
        if admitted {
            // `admitted` means every keyed level passed its check, so this never goes below zero;
            // a saturating subtraction keeps a broken caller from wrapping it.
            entry.units = entry.units.saturating_sub(UNITS_PER_REQUEST);
        }
        entry.slot = (rate.full_at(&entry), self.next_sequence);
        self.next_sequence = self.next_sequence.wrapping_add(1);
        self.by_full_at[index].insert(entry.slot, source);
        self.entries.put_at(source, level, Some(entry));
    }
}

#[cfg(test)]
mod tests;
