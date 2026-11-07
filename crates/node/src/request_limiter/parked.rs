// SPDX-License-Identifier: AGPL-3.0-only
//! The store of parked request buckets, indexed so that no operation scans it
//! (PS-222, spec §4.5, holder SL-HOLD-PS222).
//!
//! A parked bucket belongs to a closed connection. It is fully described by
//! the moment it would be full again (`full_at`), and that moment never moves
//! while the bucket is parked, so the bucket that regains fullness first is
//! also the fullest one *now*. Two indexes keep every operation logarithmic:
//!
//! * the **order index** holds every bucket under `(full_at, sequence)`: the
//!   first entry is the bucket to drop at the total, and the entries that are
//!   full again are removed from the front;
//! * the **prefix index** holds, per source prefix, the same keys: its first
//!   entry is the fullest bucket of the prefix, and a prefix with no bucket
//!   has no entry.
//!
//! The sequence number only makes keys unique and breaks a tie towards the
//! bucket parked first. The store is generic over the time type so that a test
//! can count the comparisons an eviction makes (`Ord` on the key is the only
//! thing it asks of the time).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::connection_gate::SourcePrefix;

use super::ParkingLimits;

/// Where one parked bucket sits in both indexes.
type Slot<T> = (T, u64);

/// A parked bucket and the prefix it is parked under.
struct Entry<V> {
    prefix: SourcePrefix,
    value: V,
}

/// What `ParkedBuckets::park` dropped, if it dropped anything: the latest
/// moment at which a dropped bucket would have been full again.
///
/// The caller must keep it. A prefix whose bucket was dropped may not reopen
/// with a full burst before this moment, or dropping would be a way to reset a
/// bucket (SL-HOLD-PS222, escapes E1 to E3, E6 and E9).
#[must_use = "an eviction must raise the moment the burst is withheld until"]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Eviction<T> {
    /// When the last dropped bucket would have been full again.
    pub(super) full_at: T,
}

/// The parked buckets of closed connections, bounded per prefix and in total.
pub(super) struct ParkedBuckets<T: Ord + Copy, V> {
    limits: ParkingLimits,
    next_sequence: u64,
    by_full_at: BTreeMap<Slot<T>, Entry<V>>,
    by_prefix: HashMap<SourcePrefix, BTreeSet<Slot<T>>>,
}

impl<T: Ord + Copy, V> ParkedBuckets<T, V> {
    /// An empty store under `limits`.
    pub(super) fn new(limits: ParkingLimits) -> Self {
        Self {
            limits,
            next_sequence: 0,
            by_full_at: BTreeMap::new(),
            by_prefix: HashMap::new(),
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
            if slot.0 > now {
                break;
            }
            self.remove(slot);
        }
    }

    /// Removes and returns the fullest bucket parked under `prefix`.
    pub(super) fn take(&mut self, prefix: &SourcePrefix) -> Option<V> {
        let slot = *self.by_prefix.get(prefix)?.first()?;
        self.remove(slot).map(|entry| entry.value)
    }

    /// Parks `value` under `prefix`; it is full again at `full_at`. Past the
    /// prefix share, the bucket of the prefix that is full again first is
    /// dropped; past the total, the one of the whole store. Returns what was
    /// dropped.
    #[must_use = "an eviction must raise the moment the burst is withheld until"]
    pub(super) fn park(
        &mut self,
        prefix: SourcePrefix,
        full_at: T,
        value: V,
    ) -> Option<Eviction<T>> {
        let slot = (full_at, self.next_sequence);
        self.next_sequence = self.next_sequence.wrapping_add(1);
        self.by_full_at.insert(slot, Entry { prefix, value });
        self.by_prefix.entry(prefix).or_default().insert(slot);
        let mut latest: Option<T> = None;
        while self.by_prefix.get(&prefix).map_or(0, BTreeSet::len) > self.limits.per_prefix {
            let Some(dropped) = self
                .by_prefix
                .get(&prefix)
                .and_then(|set| set.first().copied())
            else {
                break;
            };
            self.remove(dropped);
            latest = latest.max(Some(dropped.0));
        }
        while self.len() > self.limits.total {
            let Some(dropped) = self.first_slot() else {
                break;
            };
            self.remove(dropped);
            latest = latest.max(Some(dropped.0));
        }
        latest.map(|full_at| Eviction { full_at })
    }

    /// The key of the bucket that is full again first.
    fn first_slot(&self) -> Option<Slot<T>> {
        self.by_full_at.first_key_value().map(|(slot, _)| *slot)
    }

    /// Removes `slot` from both indexes, and the prefix entry when it empties.
    fn remove(&mut self, slot: Slot<T>) -> Option<Entry<V>> {
        let entry = self.by_full_at.remove(&slot)?;
        if let Some(slots) = self.by_prefix.get_mut(&entry.prefix) {
            slots.remove(&slot);
            if slots.is_empty() {
                self.by_prefix.remove(&entry.prefix);
            }
        }
        Some(entry)
    }

    /// The sizes of both indexes (tests): the keys in the order index, the keys
    /// in the prefix index and the prefixes that have an entry there.
    #[cfg(test)]
    pub(super) fn index_sizes(&self) -> IndexSizes {
        IndexSizes {
            order_keys: self.by_full_at.len(),
            prefix_keys: self.by_prefix.values().map(BTreeSet::len).sum(),
            prefixes: self.by_prefix.len(),
        }
    }
}

/// What the two indexes hold (tests).
#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub(super) struct IndexSizes {
    /// Keys in the order index.
    pub(super) order_keys: usize,
    /// Keys in the prefix index, over all prefixes.
    pub(super) prefix_keys: usize,
    /// Prefixes that have an entry in the prefix index.
    pub(super) prefixes: usize,
}

#[cfg(test)]
mod tests;
