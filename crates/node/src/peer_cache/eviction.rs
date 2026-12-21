// SPDX-License-Identifier: AGPL-3.0-only
//! Who leaves a full cache for a newcomer (networks design section
//! 4.3.1 item 1), as a pure choice over the entries and the clock it is given.
//!
//! Order: the newcomer's own group when that group is full, then a stale entry
//! anywhere when the cache is full, then the largest group. A stale entry
//! leaves at once; the oldest entry of a live pool is only a candidate for a
//! test dial, so a peer that still answers is never evicted by a newcomer.

use std::{cmp::Reverse, collections::HashMap};

use libp2p::PeerId;

use super::{
    PeerCacheCap,
    entry::{CacheEntry, group_of, is_stale},
};
use crate::connection_gate::SourcePrefix;

/// What a newcomer needs to be admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Choice {
    /// Room: neither the cache nor the newcomer's group is full.
    Free,
    /// This stale entry leaves for the newcomer.
    Evict(PeerId),
    /// This live entry is the oldest of its pool: the newcomer enters only if
    /// a test dial of it fails.
    Candidate(PeerId),
}

/// The choice for a newcomer of `group` at `now_ms`.
pub(super) fn choose(
    entries: &[CacheEntry],
    cap: PeerCacheCap,
    group: Option<SourcePrefix>,
    now_ms: u64,
) -> Choice {
    let in_group = |entry: &&CacheEntry| group_of(entry) == group;
    let group_is_full = entries.iter().filter(in_group).count() >= cap.group_limit();
    if group_is_full {
        let pool: Vec<&CacheEntry> = entries.iter().filter(in_group).collect();
        return pick(&pool, now_ms);
    }
    if entries.len() < cap.entry_limit() {
        return Choice::Free;
    }
    let all: Vec<&CacheEntry> = entries.iter().collect();
    stale_to_evict(&all, now_ms).map_or_else(|| candidate(&largest_groups(entries)), Choice::Evict)
}

/// Whether `group` holds its share of the cap without the entry of `peer`: a
/// known peer whose refresh moves it to `group` may only move there when this
/// is false.
pub(super) fn group_is_full_without(
    entries: &[CacheEntry],
    cap: PeerCacheCap,
    group: Option<SourcePrefix>,
    peer: PeerId,
) -> bool {
    entries
        .iter()
        .filter(|entry| entry.peer_id != peer && group_of(entry) == group)
        .count()
        >= cap.group_limit()
}

/// The entry that leaves first when a file holds more than the cap: the one
/// with the oldest success, and of those the one with most failed dials. No
/// clock is needed to load a file.
pub(super) fn oldest_to_drop(entries: &[CacheEntry]) -> Option<PeerId> {
    entries
        .iter()
        .min_by_key(|entry| (entry.last_success_ms, Reverse(entry.failed_dials)))
        .map(|entry| entry.peer_id)
}

/// A stale entry of `pool` when there is one, else its oldest as a candidate.
fn pick(pool: &[&CacheEntry], now_ms: u64) -> Choice {
    stale_to_evict(pool, now_ms).map_or_else(|| candidate(pool), Choice::Evict)
}

/// The stale entry of `pool` with most failed dials, and of those the one with
/// the oldest success.
fn stale_to_evict(pool: &[&CacheEntry], now_ms: u64) -> Option<PeerId> {
    pool.iter()
        .filter(|entry| is_stale(entry, now_ms))
        .max_by_key(|entry| (entry.failed_dials, Reverse(entry.last_success_ms)))
        .map(|entry| entry.peer_id)
}

/// The entry of `pool` with the oldest success as the candidate of a test dial.
/// A pool is never empty where this is called (a full group holds at least 8
/// entries, a full cache at least 256); an empty one leaves room.
fn candidate(pool: &[&CacheEntry]) -> Choice {
    pool.iter()
        .min_by_key(|entry| entry.last_success_ms)
        .map_or(Choice::Free, |entry| Choice::Candidate(entry.peer_id))
}

/// The entries of the group or groups with the most entries.
fn largest_groups(entries: &[CacheEntry]) -> Vec<&CacheEntry> {
    let mut sizes: HashMap<Option<SourcePrefix>, usize> = HashMap::new();
    for entry in entries {
        *sizes.entry(group_of(entry)).or_default() += 1;
    }
    let largest = sizes.values().copied().max().unwrap_or(0);
    entries
        .iter()
        .filter(|entry| sizes.get(&group_of(entry)) == Some(&largest))
        .collect()
}
