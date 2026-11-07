// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the indexed store of parked buckets (PS-222, SL-HOLD-PS222). The
//! store is generic over the time, so these tests use plain integers and a key
//! that counts its comparisons.

use std::{
    cmp::Ordering,
    sync::atomic::{AtomicUsize, Ordering as AtomicOrdering},
};

use super::*;

fn prefix(n: u32) -> SourcePrefix {
    SourcePrefix::V4(n)
}

fn store(per_prefix: usize, total: usize) -> ParkedBuckets<u64, u32> {
    ParkedBuckets::new(ParkingLimits { per_prefix, total })
}

fn sizes(order_keys: usize, prefix_keys: usize, prefixes: usize) -> IndexSizes {
    IndexSizes {
        order_keys,
        prefix_keys,
        prefixes,
    }
}

#[test]
fn a_taken_bucket_leaves_no_entry_in_either_index() {
    let mut parked = store(4, 10);
    assert!(parked.park(prefix(1), 30, 1).is_none());
    assert!(parked.park(prefix(1), 20, 2).is_none());
    assert!(parked.park(prefix(2), 10, 3).is_none());
    assert_eq!(parked.index_sizes(), sizes(3, 3, 2));
    assert_eq!(parked.take(&prefix(1)), Some(2), "the one full first");
    assert_eq!(parked.index_sizes(), sizes(2, 2, 2));
    assert_eq!(parked.take(&prefix(1)), Some(1));
    assert_eq!(
        parked.index_sizes(),
        sizes(1, 1, 1),
        "prefix 1 has no entry"
    );
    assert_eq!(parked.take(&prefix(1)), None);
    assert_eq!(parked.take(&prefix(2)), Some(3));
    assert_eq!(parked.index_sizes(), sizes(0, 0, 0));
}

#[test]
fn both_indexes_stay_at_the_total_under_10_000_rotating_prefixes() {
    let mut parked = store(4, 64);
    for n in 0..10_000_u32 {
        let _ = parked.park(prefix(n), u64::from(n), n);
        let expected = usize::try_from(n + 1).unwrap().min(64);
        assert_eq!(parked.index_sizes(), sizes(expected, expected, expected));
    }
    assert_eq!(parked.len(), 64);
}

#[test]
fn parking_past_the_total_drops_the_bucket_full_first_and_reports_when() {
    let mut parked = store(4, 2);
    assert!(parked.park(prefix(1), 50, 1).is_none());
    assert!(parked.park(prefix(2), 40, 2).is_none());
    let eviction = parked.park(prefix(3), 60, 3);
    assert_eq!(eviction, Some(Eviction { full_at: 40 }));
    assert_eq!(parked.take(&prefix(2)), None);
    assert_eq!(parked.take(&prefix(1)), Some(1));
    assert_eq!(parked.take(&prefix(3)), Some(3));
}

#[test]
fn parking_past_the_prefix_share_drops_a_bucket_of_that_prefix_and_reports_when() {
    let mut parked = store(2, 100);
    assert!(parked.park(prefix(1), 50, 1).is_none());
    assert!(parked.park(prefix(2), 5, 2).is_none());
    assert!(parked.park(prefix(1), 70, 3).is_none());
    let eviction = parked.park(prefix(1), 60, 4);
    assert_eq!(
        eviction,
        Some(Eviction { full_at: 50 }),
        "the earliest of prefix 1, not the earliest of the store"
    );
    assert_eq!(parked.len(), 3);
}

#[test]
fn equal_times_drop_the_bucket_parked_first() {
    let mut parked = store(4, 2);
    assert!(parked.park(prefix(1), 10, 1).is_none());
    assert!(parked.park(prefix(2), 10, 2).is_none());
    let _ = parked.park(prefix(3), 10, 3);
    assert_eq!(parked.take(&prefix(1)), None);
    assert_eq!(parked.take(&prefix(2)), Some(2));
}

#[test]
fn purging_removes_every_bucket_full_at_or_before_the_time_and_no_other() {
    let mut parked = store(4, 10);
    for (n, full_at) in [10_u64, 20, 30].into_iter().enumerate() {
        let n = u32::try_from(n).unwrap();
        assert!(parked.park(prefix(n), full_at, n).is_none());
    }
    parked.purge_through(19);
    assert_eq!(parked.index_sizes(), sizes(2, 2, 2));
    parked.purge_through(20);
    assert_eq!(parked.index_sizes(), sizes(1, 1, 1));
    assert_eq!(parked.take(&prefix(2)), Some(2));
}

#[test]
fn the_store_is_at_its_total_exactly_when_it_holds_that_many() {
    let mut parked = store(4, 2);
    assert!(!parked.is_at_total());
    let _ = parked.park(prefix(1), 1, 1);
    assert!(!parked.is_at_total());
    let _ = parked.park(prefix(2), 2, 2);
    assert!(parked.is_at_total());
}

/// How many times a [`Counted`] key was compared.
static COMPARISONS: AtomicUsize = AtomicUsize::new(0);

/// A time that counts its comparisons, to show an eviction does not scan.
#[derive(Clone, Copy, Debug)]
struct Counted(u64);

impl Ord for Counted {
    fn cmp(&self, other: &Self) -> Ordering {
        COMPARISONS.fetch_add(1, AtomicOrdering::Relaxed);
        self.0.cmp(&other.0)
    }
}

impl PartialOrd for Counted {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Counted {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Counted {}

#[test]
fn eviction_compares_at_most_256_keys_at_the_ceiling() {
    // The ceiling of `--max-parked-request-buckets`.
    const CEILING: u32 = 262_144;
    let mut parked: ParkedBuckets<Counted, ()> = ParkedBuckets::new(ParkingLimits {
        per_prefix: 16,
        total: usize::try_from(CEILING).unwrap(),
    });
    for n in 0..CEILING {
        let _ = parked.park(prefix(n), Counted(u64::from(n) + 1), ());
    }
    assert_eq!(parked.len(), usize::try_from(CEILING).unwrap());
    COMPARISONS.store(0, AtomicOrdering::Relaxed);
    let eviction = parked.park(prefix(CEILING), Counted(u64::from(CEILING) + 1), ());
    let comparisons = COMPARISONS.load(AtomicOrdering::Relaxed);
    assert!(eviction.is_some(), "the store was at its total");
    assert!(
        comparisons <= 256,
        "an eviction at the ceiling compared {comparisons} keys; a scan compares {CEILING}"
    );
}
