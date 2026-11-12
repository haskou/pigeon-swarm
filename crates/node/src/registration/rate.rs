// SPDX-License-Identifier: AGPL-3.0-only
//! How fast one source prefix may send `Register` requests (ADR 0021 section
//! 2.3, spec 4.5, holder SL-HOLD-PS597): a token bucket per source prefix.
//!
//! A `Register` costs the node a canonical key check, a hash and one `XEdDSA`
//! signature check on a blocking thread, and an accepted one a database commit
//! under the store mutex (ADR 0021 section 2.14). The limiter runs on the swarm
//! loop before the `Register` job slot is taken: a request over the rate is
//! dropped unanswered, with no slot, no thread and no signature check.
//!
//! **Charged for every admitted `Register`**, a bad signature included: the
//! limiter cannot know the signature is bad without paying for the check. A
//! request that the per-connection request bucket already dropped never reaches
//! it, so that bucket stays the per-peer bound (PS-128). There is no exemption
//! for a `--peer` (a `Register` is never replicated by this node) and no
//! `PeerId` is kept: a client picks its `PeerId` for every connection (spec 4.5,
//! PS-399). A connection with no source prefix (one the node dialed) is one
//! shared key, like the publishes of the directory.
//!
//! **A burst of 64 is one device in every network.** A linking device registers
//! one mailbox per network it joins, up to `MAX_NETWORKS` = 64, from one source
//! prefix, so a smaller burst would refuse a legitimate linking (the default
//! `--register-burst-per-prefix`).
//!
//! **The table is bounded, and a dropped entry is not a reset (PS-222).** An
//! entry is kept only while its bucket is not full: a full bucket is the same as
//! no entry, so a bucket that is full again is dropped by [`sweep`]. The table
//! holds at most `cap` entries (`--max-parked-request-buckets`). At the cap the
//! entry that is full again first is dropped and `withheld_until` rises to the
//! moment that entry would have been full again (never lowers). Until then a
//! prefix that has no entry gets a new entry that opens *empty*, not full, and
//! earns at the configured rate like any other, so dropping an entry is never a
//! way to refill a bucket. The entries are indexed by that moment, so no
//! operation scans the table.
//!
//! **What is left (residual, spec 4.5, signed by the user 2026-11-11).** An attacker
//! who holds the table at its cap makes every prefix without an entry open
//! empty: its first `Register` waits up to one token (a minute at the default
//! rate). The memory of an entry is about 0.25 KiB (computed from the layouts of
//! the standard library, not measured): about 16 MiB at the default cap of 65536.
//! A restart clears the table.
//!
//! The bound on the commits one mailbox may cause, which reuses this arithmetic,
//! is the child module `mailbox_commits` ([`MailboxCommitBuckets`]).
//!
//! The arithmetic is in integers, in units of 1/3 600 000 000 000 of a request:
//! a bucket gains `per_hour` units every nanosecond, so a long-lived bucket never
//! drifts. The clock is monotonic ([`Instant`]); a step backwards refills
//! nothing.
//!
//! [`sweep`]: RegisterLimiter::sweep

use std::{
    collections::{BTreeMap, HashMap},
    time::{Duration, Instant},
};

use crate::connection_gate::SourcePrefix;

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
/// registering a mailbox in every network at once (SL-HOLD-PS597).
pub const DEFAULT_BURST: u32 = 64;
/// The least `--registers-per-hour-per-prefix`.
pub const MIN_PER_HOUR: u32 = 1;
/// The greatest `--registers-per-hour-per-prefix`: one a second.
pub const MAX_PER_HOUR: u32 = 3_600;
/// The default `--registers-per-hour-per-prefix` (SL-HOLD-PS597).
pub const DEFAULT_PER_HOUR: u32 = 60;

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

/// The `Register` buckets of one node, one per source prefix whose bucket is
/// not full. See the module documentation.
pub struct RegisterLimiter {
    rate: RegisterRate,
    cap: usize,
    next_sequence: u64,
    entries: HashMap<Option<SourcePrefix>, Entry>,
    /// Every entry under `(full_at, sequence)`: its first key is the entry to
    /// drop at the cap, and the entries that are full again are at the front.
    by_full_at: BTreeMap<Slot, Option<SourcePrefix>>,
    /// The latest moment at which an entry the table dropped would have been
    /// full again. Until then a prefix without an entry opens empty. Only ever
    /// raised (`max`), so a later, lighter drop cannot shorten it.
    withheld_until: Option<Instant>,
}

impl RegisterLimiter {
    /// No entry yet, at most `cap` of them (a cap of `0` is read as `1`, so a
    /// request that was charged is always remembered).
    #[must_use]
    pub fn new(rate: RegisterRate, cap: usize) -> Self {
        Self {
            rate,
            cap: cap.max(1),
            next_sequence: 0,
            entries: HashMap::new(),
            by_full_at: BTreeMap::new(),
            withheld_until: None,
        }
    }

    /// Takes one request of `source` at `now`: `true` when the bucket had one,
    /// `false` when the request is over the rate and must be dropped. A refusal
    /// spends nothing. `None` is the one shared key of connections with no
    /// source prefix.
    pub fn admit(&mut self, source: Option<SourcePrefix>, now: Instant) -> bool {
        // An entry that exists is used even when it is full again: its prefix
        // already paid for it, and it must not open empty because of a drop of
        // someone else's entry.
        let current = match self.entries.get(&source).copied() {
            Some(entry) => {
                self.by_full_at.remove(&entry.slot);
                self.refreshed(entry, now)
            }
            None => self.new_entry(now),
        };
        let (units, admitted) = match current.units.checked_sub(UNITS_PER_REQUEST) {
            Some(left) => (left, true),
            None => (current.units, false),
        };
        self.track(source, Entry { units, ..current });
        admitted
    }

    /// Drops every entry that is full again at `now`: a full bucket is the same
    /// as no entry, so it must not count towards the cap. Called by the node
    /// once a minute, and on every request of a prefix without an entry.
    pub fn sweep(&mut self, now: Instant) {
        while let Some((&slot, &source)) = self.by_full_at.first_key_value() {
            if slot.0 > now {
                break;
            }
            self.by_full_at.remove(&slot);
            self.entries.remove(&source);
        }
    }

    /// How many entries the table holds (tests; at most the cap).
    #[must_use]
    pub fn tracked_prefixes(&self) -> usize {
        self.entries.len()
    }

    /// The bucket a prefix without an entry starts with: empty while a dropped
    /// entry is withheld, full otherwise. Makes room first, so the table never
    /// passes its cap.
    fn new_entry(&mut self, now: Instant) -> Entry {
        self.sweep(now);
        if self.entries.len() >= self.cap {
            self.drop_first_to_expire();
        }
        let withheld = self.withheld_until.is_some_and(|until| now < until);
        Entry {
            units: if withheld { 0 } else { self.rate.capacity() },
            refreshed_at: now,
            // Replaced by `track`.
            slot: (now, 0),
        }
    }

    /// Drops the entry that is full again first and withholds the full burst
    /// until the moment it would have been full: dropping is not a reset.
    fn drop_first_to_expire(&mut self) {
        if let Some((slot, source)) = self.by_full_at.pop_first() {
            self.entries.remove(&source);
            self.withheld_until = self.withheld_until.max(Some(slot.0));
        }
    }

    /// `entry` brought up to date at `now` ([`RegisterRate::refreshed`]).
    fn refreshed(&self, entry: Entry, now: Instant) -> Entry {
        self.rate.refreshed(entry, now)
    }

    /// When `entry` will be full again ([`RegisterRate::full_at`]).
    fn full_at(&self, entry: &Entry) -> Instant {
        self.rate.full_at(entry)
    }

    /// Stores `entry` for `source` under its new place in the order index.
    fn track(&mut self, source: Option<SourcePrefix>, mut entry: Entry) {
        entry.slot = (self.full_at(&entry), self.next_sequence);
        self.next_sequence = self.next_sequence.wrapping_add(1);
        self.by_full_at.insert(entry.slot, source);
        self.entries.insert(source, entry);
    }
}

#[cfg(test)]
mod tests;
