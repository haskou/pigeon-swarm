// SPDX-License-Identifier: AGPL-3.0-only
//! How fast one mailbox may cause accepted `Register` commits (ADR 0021 sections
//! 2.3 and 2.14, spec 4.5, finding F1 of SL-DEC-PS597, holder SL-PRE-PS1105):
//! a token bucket per mailbox id, charged only by a commit that returned `Ok`.
//!
//! The per-prefix limiter of the parent module bounds what one *source* may
//! send; it cannot bound what one *mailbox* costs, because an admitted owner
//! sends higher versions of one mailbox from many prefixes. Every such version
//! is an accepted commit (about 1.77 ms under the store mutex, ADR 0021 section
//! 2.14), so without this bound one owner rotating one mailbox from many
//! prefixes, or many owners doing it, saturate the `Register` class.
//!
//! **The numbers.** [`MAILBOX_COMMIT_BURST`] is 16 and
//! [`MAILBOX_COMMITS_PER_HOUR`] is 60 (one a minute), no flag. *Burst:* at the
//! default ceiling of 1024 mailboxes the burst window `1024 x 16 x t_c` is about
//! 29 s at the measured `t_c` = 1.77 ms, under the 60 s rotation retry of PS-808
//! and PS-504, with a factor 2 margin. *Rate:* `1024 x 60` an hour is 17 commits
//! a second, about 3 percent of the measured capacity of the class (about 565
//! commits a second). Both are the values of SL-DEC-PS597-r2.
//!
//! **What is charged.** The registry asks [`has_token`] for an `Insert` or a
//! `Replace` decision, before it opens a write transaction, and charges
//! ([`charge`]) once, after the commit returned `Ok`, an insert included. A
//! repeat of the held record, a refusal (of the record, the quota or the owner's
//! admission policy), a refusal found inside the write transaction and a store
//! error are never charged, and an empty bucket changes no other answer: it
//! only turns a new version that would have been stored into
//! `RegisterRefusal::CommitRate` with no transaction (the wire answer is
//! `QUOTA_EXCEEDED`, no protocol change).
//!
//! **The mark: a replay cannot hold back the newest version.** Anyone who holds
//! signed older versions of a mailbox (each a valid new version at a node that
//! lags) could spend every refill on one of them, and the owner's newest
//! version, the one that revokes a write key, would wait behind them. So each
//! entry keeps a high-water mark: the highest version the adapter refused as
//! `CommitRate` ([`mark_refused`]). While it is set, [`has_token`] says no to a
//! version *below* it even when a token is there, and nothing is charged; a
//! version at or above the mark may commit, and the charge clears it
//! ([`charge`]). The mark goes with its entry (full again). The delay a
//! revocation can suffer is one refill plus the owner's retry, not the number
//! of versions an attacker holds. Only the adapter sets the mark, under its
//! lock, after a `CommitRate` decision, never inside the pure closure of
//! `decide_verified`.
//!
//! **The table is bounded, and a bucket is never evicted.** An entry is kept
//! only while its bucket is not full: a full bucket is the same as no entry, so
//! an entry that is full again is dropped by the sweep, from the front of an
//! index ordered by that moment (no scan). Nothing else drops an entry, so
//! dropping is never a way to refill a bucket, and the entry of a *removed*
//! mailbox stays until it is full again (a drop on removal would be a reset).
//! At any time the entries are at most the ids committed within the last full
//! refill time (16 min), which on the wire path is at most the held mailboxes or
//! `max_total_bytes / MIN_MAILBOX_BYTES` (the quota of mailbox slots), whichever
//! is larger, plus the ids removed within the last 16 min (`remove` has no
//! wire path today; the garbage collection of O3 is its caller).
//!
//! **Memory (computed, not measured).** On the Linux container targets an
//! `Instant` is 16 bytes, so a `Bucket` is 56 bytes (units 8, refreshed 16,
//! order key 24, mark 8). The `HashMap` slot is 88 bytes plus one control byte,
//! at most about 200 bytes an entry just after the table doubled; the order
//! index is a `BTreeMap` leaf of 11 keys of 24 bytes and 11 ids of 32 bytes, at
//! worst about 125 bytes an entry. Together about 0.32 KiB an entry, so about
//! 0.33 MiB at the default 1024 mailboxes (rounded up). The mark is 8 of the 56
//! bytes of a `Bucket`.
//!
//! **Where it lives.** The state is inside each registry adapter, under the
//! lock the adapter already takes, so a check and the charge it leads to see
//! one state. The bound is *per store handle*: the node opens one handle
//! (`main.rs`), so it is per node; a second handle on the same file (a test, an
//! inspection tool) has its own buckets. A restart refills every bucket. The
//! replication intake of PS-124 stores registrations too, and must go through
//! `decide_verified` of the registry, which asks for the bucket, and not around
//! it.
//!
//! The arithmetic is the one of the parent module, in integers, so a bucket of a
//! mailbox that rotates for years never drifts; the clock is monotonic
//! ([`Instant`], passed by the adapter) and a step backwards refills nothing.
//!
//! [`has_token`]: MailboxCommitBuckets::has_token
//! [`charge`]: MailboxCommitBuckets::charge
//! [`mark_refused`]: MailboxCommitBuckets::mark_refused

use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    num::NonZeroU64,
    time::Instant,
};

use pigeon_proto::mailbox_id::MailboxId;

use super::{Entry, RegisterRate, Slot, UNITS_PER_REQUEST};

/// Accepted `Register` commits one mailbox may cause at once after being idle:
/// at the default ceiling of 1024 mailboxes the burst window is about 29 s,
/// under the 60 s rotation retry of PS-808 and PS-504 with a factor 2 margin
/// (SL-DEC-PS597-r2).
pub const MAILBOX_COMMIT_BURST: u32 = 16;

/// Accepted `Register` commits an hour one mailbox may keep up: 1024 mailboxes
/// at this rate are 17 commits a second, about 3 percent of the measured
/// capacity of the `Register` class (SL-DEC-PS597-r2).
pub const MAILBOX_COMMITS_PER_HOUR: u32 = 60;

/// The rate of one mailbox, built from the two constants (both are inside the
/// ranges that [`RegisterRate::new`] validates).
const COMMIT_RATE: RegisterRate = RegisterRate {
    burst: MAILBOX_COMMIT_BURST,
    per_hour: MAILBOX_COMMITS_PER_HOUR,
};

/// One tracked bucket: the token state of [`Entry`] and the high-water mark of
/// the versions refused as `CommitRate` (see the module documentation).
#[derive(Clone, Copy)]
struct Bucket {
    entry: Entry,
    /// The highest version refused as `CommitRate` while this entry exists. A
    /// version of zero refuses nothing below it, so it is the same as no mark.
    refused_up_to: Option<NonZeroU64>,
}

/// The commit buckets of one registry adapter, one per mailbox whose bucket is
/// not full. See the module documentation.
#[derive(Default)]
pub struct MailboxCommitBuckets {
    next_sequence: u64,
    entries: HashMap<MailboxId, Bucket>,
    /// Every entry under `(full_at, sequence)`: the entries that are full again
    /// are at the front.
    by_full_at: BTreeMap<Slot, MailboxId>,
}

impl fmt::Debug for MailboxCommitBuckets {
    /// The number of entries only: an entry is keyed by a mailbox id, which
    /// never goes to a log line (ADR 0021 section 2.1).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailboxCommitBuckets")
            .field("entries", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl MailboxCommitBuckets {
    /// No entry: every mailbox has a full bucket.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a new version `version` of `mailbox_id` may commit at `now`: the
    /// bucket holds a token, and `version` is not below the mark of refused
    /// versions. Nothing is spent (the charge is [`charge`](Self::charge), after
    /// the commit); the only change is that the entries that are full again are
    /// dropped, which no answer can tell from keeping them.
    pub fn has_token(&mut self, mailbox_id: &MailboxId, version: u64, now: Instant) -> bool {
        self.sweep(now);
        self.entries.get(mailbox_id).is_none_or(|bucket| {
            let below_mark = bucket
                .refused_up_to
                .is_some_and(|mark| version < mark.get());
            !below_mark && COMMIT_RATE.refreshed(bucket.entry, now).units >= UNITS_PER_REQUEST
        })
    }

    /// Raises the mark of `mailbox_id` to `version`, which the adapter just
    /// refused as `CommitRate`. The adapter calls it under its lock after that
    /// decision, never from the closure of `decide_verified`. A refusal always
    /// comes from an existing entry (a full bucket has a token), so a missing
    /// entry is left alone.
    pub fn mark_refused(&mut self, mailbox_id: &MailboxId, version: u64) {
        if let Some(bucket) = self.entries.get_mut(mailbox_id) {
            bucket.refused_up_to = bucket.refused_up_to.max(NonZeroU64::new(version));
        }
    }

    /// Spends one commit of `mailbox_id` at `now` and clears its mark. The
    /// registry calls it once per commit that returned `Ok`, after
    /// [`has_token`](Self::has_token) said yes; a bucket without a token spends
    /// nothing more (it stays empty).
    pub fn charge(&mut self, mailbox_id: &MailboxId, now: Instant) {
        let entry = match self.entries.remove(mailbox_id) {
            Some(bucket) => {
                self.by_full_at.remove(&bucket.entry.slot);
                COMMIT_RATE.refreshed(bucket.entry, now)
            }
            None => Entry {
                units: COMMIT_RATE.capacity(),
                refreshed_at: now,
                // Replaced by `track`.
                slot: (now, 0),
            },
        };
        let units = entry.units.saturating_sub(UNITS_PER_REQUEST);
        self.track(*mailbox_id, Entry { units, ..entry });
    }

    /// How many entries the table holds (tests).
    #[must_use]
    pub fn tracked_mailboxes(&self) -> usize {
        self.entries.len()
    }

    /// Drops every entry that is full again at `now`.
    fn sweep(&mut self, now: Instant) {
        while let Some((&slot, &mailbox_id)) = self.by_full_at.first_key_value() {
            if slot.0 > now {
                break;
            }
            self.by_full_at.remove(&slot);
            self.entries.remove(&mailbox_id);
        }
    }

    /// Stores `entry` for `mailbox_id` under its new place in the order index,
    /// with no mark.
    fn track(&mut self, mailbox_id: MailboxId, mut entry: Entry) {
        entry.slot = (COMMIT_RATE.full_at(&entry), self.next_sequence);
        self.next_sequence = self.next_sequence.wrapping_add(1);
        self.by_full_at.insert(entry.slot, mailbox_id);
        let bucket = Bucket {
            entry,
            refused_up_to: None,
        };
        self.entries.insert(mailbox_id, bucket);
    }
}

/// The instant the adapters give the buckets: the monotonic clock, shifted in a
/// test by [`advance_clock`] so that a refill can be reached without a sleep.
pub(crate) fn now() -> Instant {
    clock::shifted(Instant::now())
}

/// Moves the clock of [`now`] forward by `by`, for this thread only (tests).
#[cfg(test)]
pub(crate) fn advance_clock(by: std::time::Duration) {
    clock::advance(by);
}

#[cfg(test)]
mod clock {
    use std::{cell::Cell, time::Duration, time::Instant};

    thread_local! {
        static SHIFT: Cell<Duration> = const { Cell::new(Duration::ZERO) };
    }

    pub(super) fn shifted(now: Instant) -> Instant {
        now + SHIFT.with(Cell::get)
    }

    pub(super) fn advance(by: Duration) {
        SHIFT.with(|shift| shift.set(shift.get() + by));
    }
}

/// In a product build the clock is not shifted.
#[cfg(not(test))]
mod clock {
    use std::time::Instant;

    pub(super) const fn shifted(now: Instant) -> Instant {
        now
    }
}

#[cfg(test)]
mod tests;
