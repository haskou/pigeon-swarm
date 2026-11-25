// SPDX-License-Identifier: AGPL-3.0-only
//! How fast one mailbox may cause accepted `Register` commits (ADR 0021 sections 2.3.1 and
//! 2.14, spec 4.5): a token bucket per mailbox id, charged only by a commit that returned `Ok`.
//! The per-prefix limiter of the parent module bounds a *source*; this one bounds what one
//! *mailbox* costs, because an owner rotates one mailbox from many prefixes.
//!
//! The registry asks [`has_token`] before it opens a write transaction and [`charge`]s once
//! after the commit; a repeat, a refusal and a store error are never charged. Only an entry
//! that is full again is dropped, so a bucket is never evicted. A high-water mark
//! ([`mark_refused`], set only by the adapter) keeps a replay of an older signed version from
//! holding back the newest one (it may revoke a write key). The state lives in each
//! registry adapter, per store handle, under its lock.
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
/// under the 60 s rotation retry of the clients with a factor 2 margin.
pub const MAILBOX_COMMIT_BURST: u32 = 16;

/// Accepted `Register` commits an hour one mailbox may keep up: 1024 mailboxes
/// at this rate are 17 commits a second, about 3 percent of the measured
/// capacity of the `Register` class.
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
