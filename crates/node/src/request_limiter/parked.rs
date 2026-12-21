// SPDX-License-Identifier: AGPL-3.0-only
//! The store of parked request buckets, indexed so that no operation scans it (spec
//! §4.5). A parked bucket belongs to a closed connection and is fully described by
//! the moment it would be full again (`full_at`), which never moves while it is
//! parked, so the bucket that regains fullness first is also the fullest one now.
//! The indexes keep every operation logarithmic:
//!
//! * the **order index** holds every bucket under `(full_at, sequence)`: the first
//!   entry is the bucket to drop at the total, and the entries that are full again
//!   are removed from the front;
//! * the **prefix index** holds, per source prefix, the same keys: its first entry is
//!   the fullest bucket of the prefix. A native IPv6 source also has one per `/48` and one
//!   per `/32`, each capped by the level rule (ADR 0021 section 2.0, "IPv6 levels"; the
//!   `/48` holds at most the share of a prefix, the `/32` at most
//!   `min(4 x share, floor(total / 2))`), so one allocation rotating its `/56` prefixes
//!   keeps no more than one `/48` share.
//!
//! A bucket dropped at the `/48` or `/32` cap withholds the full burst from that `/48` or
//! `/32` alone until the dropped bucket would have been full, so one allocation that rotates
//! its `/56` prefixes cannot make every other source open empty; a drop at the prefix share or at
//! the total withholds it from every source (see [`Eviction`]).
//!
//! The sequence number only makes keys unique. The store is generic over the time
//! type so that a test can count the comparisons an eviction makes.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::connection_gate::{Level, LevelCaps, SourceKeys, SourcePrefix, prefix_at};

use super::ParkingLimits;

/// Where one parked bucket sits in both indexes.
type Slot<T> = (T, u64);

/// A parked bucket and the source it is parked under.
struct Entry<V> {
    source: SourceKeys,
    value: V,
}

/// The prefix of `source` at each level, in the order of [`Level::ALL`]; a level a source has
/// no key at is `None`.
fn prefixes_of(source: SourceKeys) -> [Option<SourcePrefix>; 3] {
    Level::ALL.map(|level| prefix_at(source, level))
}

/// What `ParkedBuckets::park` dropped, if it dropped anything: the latest
/// moment at which a dropped bucket would have been full again.
///
/// The caller must keep it. A prefix whose bucket was dropped may not reopen
/// with a full burst before this moment, or dropping would be a way to reset a
/// bucket (escapes E1 to E3, E6 and E9).
#[must_use = "an eviction must raise the moment the burst is withheld until"]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Eviction<T> {
    /// When the last dropped bucket would have been full again.
    pub(super) full_at: T,
}

/// The parked buckets of closed connections, bounded per prefix and in total.
pub(super) struct ParkedBuckets<T: Ord + Copy, V> {
    limits: ParkingLimits,
    caps: LevelCaps,
    next_sequence: u64,
    by_full_at: BTreeMap<Slot<T>, Entry<V>>,
    /// Per level, the slots of every source prefix at that level.
    by_prefix: [HashMap<SourcePrefix, BTreeSet<Slot<T>>>; 3],
    /// Per group level (`/48`, `/32`), the moment a bucket dropped at its cap would have been
    /// full, by group prefix.
    withheld: [HashMap<SourcePrefix, T>; 2],
    /// The same moments in order, so the ones that have passed are removed from the front.
    withheld_order: BTreeMap<Slot<T>, (usize, SourcePrefix)>,
}

impl<T: Ord + Copy, V> ParkedBuckets<T, V> {
    /// An empty store under `limits`.
    pub(super) fn new(limits: ParkingLimits) -> Self {
        Self {
            limits,
            caps: LevelCaps::from_share(
                u64::try_from(limits.per_prefix).unwrap_or(u64::MAX),
                Some(u64::try_from(limits.total).unwrap_or(u64::MAX)),
            ),
            next_sequence: 0,
            by_full_at: BTreeMap::new(),
            by_prefix: [HashMap::new(), HashMap::new(), HashMap::new()],
            withheld: [HashMap::new(), HashMap::new()],
            withheld_order: BTreeMap::new(),
        }
    }

    /// How many buckets are parked.
    pub(super) fn len(&self) -> usize {
        self.by_full_at.len()
    }

    /// Whether the store holds as many buckets as its total allows.
    pub(super) fn is_at_total(&self) -> bool {
        self.len() >= self.limits.total
    }

    /// Removes every bucket that is full again at `now` (`full_at <= now`):
    /// a full bucket is the same as no bucket, so it must not count towards
    /// the total.
    pub(super) fn purge_through(&mut self, now: T) {
        while let Some(slot) = self.first_slot() {
            if slot.0 > now || self.remove(slot).is_none() {
                break;
            }
        }
        while let Some(entry) = self.withheld_order.first_entry() {
            if entry.key().0 > now {
                break;
            }
            let ((until, _), (level, prefix)) = entry.remove_entry();
            if self.withheld[level].get(&prefix) == Some(&until) {
                self.withheld[level].remove(&prefix);
            }
        }
    }

    /// Whether a bucket dropped at the `/48` or the `/32` of `source` would not be full again
    /// yet at `now`.
    pub(super) fn is_withheld(&self, source: SourceKeys, now: T) -> bool {
        [source.site, source.allocation]
            .into_iter()
            .zip(&self.withheld)
            .any(|(prefix, table)| {
                prefix
                    .and_then(|prefix| table.get(&prefix))
                    .is_some_and(|until| *until > now)
            })
    }

    /// Records that a bucket dropped at a group level would have been full at `full_at`.
    /// Returns `false`, and records nothing, when the table holds as many moments as the total
    /// allows: the caller then withholds from every source.
    fn withhold(&mut self, level: Level, prefix: SourcePrefix, full_at: T) -> bool {
        if self.withheld_order.len() >= self.limits.total {
            return false;
        }
        let table = &mut self.withheld[level.index() - 1];
        let until = table
            .get(&prefix)
            .map_or(full_at, |held| (*held).max(full_at));
        table.insert(prefix, until);
        self.withheld_order
            .insert((until, self.next_sequence), (level.index() - 1, prefix));
        self.next_sequence = self.next_sequence.wrapping_add(1);
        true
    }

    /// Removes and returns the fullest bucket parked under the base `prefix`.
    pub(super) fn take(&mut self, prefix: &SourcePrefix) -> Option<V> {
        let slot = *self.by_prefix[Level::Base.index()].get(prefix)?.first()?;
        self.remove(slot).map(|entry| entry.value)
    }

    /// Parks `value` under `source`; it is full again at `full_at`. Past the share of a level
    /// (the prefix share at the base prefix and at the `/48`, the `/32` cap at the `/32`), the
    /// bucket of that prefix that is full again first is dropped; past the total, the one of the
    /// whole store. Returns what was dropped.
    #[must_use = "an eviction must raise the moment the burst is withheld until"]
    pub(super) fn park(&mut self, source: SourceKeys, full_at: T, value: V) -> Option<Eviction<T>> {
        let slot = (full_at, self.next_sequence);
        self.next_sequence = self.next_sequence.wrapping_add(1);
        self.by_full_at.insert(slot, Entry { source, value });
        for (table, prefix) in self.by_prefix.iter_mut().zip(prefixes_of(source)) {
            if let Some(prefix) = prefix {
                table.entry(prefix).or_default().insert(slot);
            }
        }
        let mut latest: Option<T> = None;
        for (level, prefix) in Level::ALL.into_iter().zip(prefixes_of(source)) {
            let Some(prefix) = prefix else { continue };
            let cap = usize::try_from(self.caps.of(level)).unwrap_or(usize::MAX);
            while self.by_prefix[level.index()]
                .get(&prefix)
                .map_or(0, BTreeSet::len)
                > cap
            {
                let Some(dropped) = self.by_prefix[level.index()]
                    .get(&prefix)
                    .and_then(|set| set.first().copied())
                else {
                    break;
                };
                // Ends when nothing was removed, so a loop never spins on a slot that stays.
                if self.remove(dropped).is_none() {
                    break;
                }
                if level == Level::Base || !self.withhold(level, prefix, dropped.0) {
                    latest = latest.max(Some(dropped.0));
                }
            }
        }
        while self.len() > self.limits.total {
            let Some(dropped) = self.first_slot() else {
                break;
            };
            if self.remove(dropped).is_none() {
                break;
            }
            latest = latest.max(Some(dropped.0));
        }
        latest.map(|full_at| Eviction { full_at })
    }

    /// The key of the bucket that is full again first.
    fn first_slot(&self) -> Option<Slot<T>> {
        self.by_full_at.first_key_value().map(|(slot, _)| *slot)
    }

    /// Removes `slot` from the order index and from the prefix index of every level, and the
    /// prefix entry when it empties.
    fn remove(&mut self, slot: Slot<T>) -> Option<Entry<V>> {
        let entry = self.by_full_at.remove(&slot)?;
        for (table, prefix) in self.by_prefix.iter_mut().zip(prefixes_of(entry.source)) {
            let Some(prefix) = prefix else { continue };
            if let Some(slots) = table.get_mut(&prefix) {
                slots.remove(&slot);
                if slots.is_empty() {
                    table.remove(&prefix);
                }
            }
        }
        Some(entry)
    }

    /// The sizes of the order index and of the base prefix index (tests): the keys in the
    /// order index, the keys in the base prefix index and the prefixes that have an entry there.
    #[cfg(test)]
    pub(super) fn index_sizes(&self) -> IndexSizes {
        IndexSizes {
            order_keys: self.by_full_at.len(),
            prefix_keys: self.by_prefix[0].values().map(BTreeSet::len).sum(),
            prefixes: self.by_prefix[0].len(),
        }
    }

    /// How many groups have a wait that has not passed (tests).
    #[cfg(test)]
    pub(super) fn withheld_groups(&self) -> usize {
        self.withheld.iter().map(HashMap::len).sum()
    }

    /// How many slots each level's prefix index holds, over all its prefixes, in the order
    /// base, `/48`, `/32` (tests).
    #[cfg(test)]
    pub(super) fn level_keys(&self) -> [usize; 3] {
        self.by_prefix
            .each_ref()
            .map(|table| table.values().map(BTreeSet::len).sum())
    }
}

/// What the indexes hold (tests).
#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub(super) struct IndexSizes {
    /// Keys in the order index.
    pub(super) order_keys: usize,
    /// Keys in the base prefix index, over all prefixes.
    pub(super) prefix_keys: usize,
    /// Prefixes that have an entry in the base prefix index.
    pub(super) prefixes: usize,
}

#[cfg(test)]
mod tests;
