// SPDX-License-Identifier: AGPL-3.0-only
//! The order in which a restarted node dials its cache (networks
//! design section 4.3.1 item 1): live entries before stale ones; inside
//! each, one entry of each group in turn, newest first within a group, so no
//! single network is tried before the others.

use std::cmp::Reverse;

use libp2p::Multiaddr;
use pigeon_net::dial_filter::{DialPolicy, check_dial};

use super::entry::{CacheEntry, group_of, is_stale};

/// The addresses to dial at `now_ms`, each pinned to its entry's `PeerId`. An
/// address the dial filter refuses under `policy` is skipped.
pub(super) fn dial_plan(entries: &[CacheEntry], now_ms: u64, policy: DialPolicy) -> Vec<Multiaddr> {
    let (stale, live): (Vec<&CacheEntry>, Vec<&CacheEntry>) =
        entries.iter().partition(|entry| is_stale(entry, now_ms));
    interleaved(live)
        .into_iter()
        .chain(interleaved(stale))
        .flat_map(|entry| dialable_addresses(entry, policy))
        .collect()
}

/// The addresses of `entry` to dial under `policy`: each pinned to its `PeerId`,
/// those the dial filter refuses skipped.
pub(super) fn dialable_addresses(
    entry: &CacheEntry,
    policy: DialPolicy,
) -> impl Iterator<Item = Multiaddr> {
    entry
        .addresses
        .iter()
        .filter(move |address| check_dial(address, policy).is_ok())
        .cloned()
}

/// `entries` newest first, then taken one group at a time in turn. A group
/// takes its place in the turn order by its newest entry.
fn interleaved(mut entries: Vec<&CacheEntry>) -> Vec<&CacheEntry> {
    entries.sort_by_key(|entry| Reverse(entry.last_success_ms));
    let mut groups: Vec<(_, Vec<&CacheEntry>)> = Vec::new();
    for entry in entries {
        let key = group_of(entry);
        match groups.iter_mut().find(|(group, _)| *group == key) {
            Some((_, members)) => members.push(entry),
            None => groups.push((key, vec![entry])),
        }
    }
    let rounds = groups.iter().map(|(_, members)| members.len()).max();
    (0..rounds.unwrap_or(0))
        .flat_map(|round| {
            groups
                .iter()
                .filter_map(move |(_, members)| members.get(round))
        })
        .copied()
        .collect()
}
