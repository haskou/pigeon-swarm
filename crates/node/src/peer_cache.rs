// SPDX-License-Identifier: AGPL-3.0-only
//! The peer cache (networks design section 4.3.1 item 1): the
//! peers this node proved on connections it opened, kept in one canonical file
//! so a restarted node has somewhere to dial before it asks anyone.
//!
//! The core is pure: the rules take the clock as an argument and do no I/O.
//! `file` is the one encoding, `store` the one adapter that reads and
//! writes it. Only a [`VerifiedOutbound`] writes the cache, and an entry is a
//! dial hint with no authority: every dial of it is pinned to its `PeerId`, and
//! the file carries no signature of its own.

mod address;
mod cap;
mod entry;
mod eviction;
mod file;
mod plan;
mod store;
#[cfg(test)]
pub(crate) mod test_builders;
mod test_dial;
mod verified;

use libp2p::{Multiaddr, PeerId};
use pigeon_net::dial_filter::DialPolicy;

pub use cap::{DEFAULT_ENTRIES, MAX_ENTRIES, MIN_ENTRIES, PeerCacheCap, PeerCacheCapError};
pub use entry::{CacheEntry, is_stale};
pub use file::{PeerCacheFileError, max_file_bytes};
pub use store::FILE_NAME;
pub use test_dial::TestDialOutcome;
pub use verified::VerifiedOutbound;

pub(crate) use address::pinned_peer;
pub(crate) use entry::GROUP_LENGTHS;
pub(crate) use file::encode_entries;

use entry::group_of;
use eviction::Choice;
use test_dial::TestDials;

/// What recording a success did to the cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheWrite {
    /// The peer is in the cache, new or refreshed.
    Written,
    /// The peer is in the cache and this stale entry left for it.
    Replaced(PeerId),
    /// The peer waits for a test dial of `candidate`, the oldest entry of its
    /// pool: it enters only if that dial fails ([`PeerCache::resolve_test_dial`]).
    TestDial {
        /// The entry to dial, pinned to its `PeerId`.
        candidate: PeerId,
    },
    /// The peer did not enter: its pool holds only recent successes, or ten
    /// test dials are already pending.
    Dropped,
}

/// The peers proved on outbound connections, at most the cap, at most a 32nd
/// of it from one group of source networks.
pub struct PeerCache {
    cap: PeerCacheCap,
    policy: DialPolicy,
    /// Ascending by `PeerId` bytes, the order of the file.
    entries: Vec<CacheEntry>,
    pending: TestDials,
}

impl PeerCache {
    /// A cache with no entry. `policy` is the dial filter every dial of the
    /// cache passes.
    #[must_use]
    pub fn empty(cap: PeerCacheCap, policy: DialPolicy) -> Self {
        Self {
            cap,
            policy,
            entries: Vec::new(),
            pending: TestDials::default(),
        }
    }

    /// The dial filter every dial of the cache passes, and the one of a bootstrap that starts
    /// from it.
    #[must_use]
    pub const fn policy(&self) -> DialPolicy {
        self.policy
    }

    /// The cache in `bytes`, a file of the one canonical encoding. A file with
    /// more entries than `cap` (the cap was lowered) loses the entries with the
    /// oldest success until it fits. The per-group cap is checked first, at the
    /// lowered cap: a file that holds more entries of one group than the lowered
    /// cap allows is refused whole, never trimmed group by group.
    ///
    /// # Errors
    /// [`PeerCacheFileError`] when the file is longer than the cap allows, holds
    /// a group over the cap or is not canonical.
    pub fn decode(
        bytes: &[u8],
        cap: PeerCacheCap,
        policy: DialPolicy,
    ) -> Result<Self, PeerCacheFileError> {
        let mut cache = Self::empty(cap, policy);
        cache.entries = file::decode_entries(bytes, cap)?;
        for _ in 0..cache.entries.len().saturating_sub(cap.entry_limit()) {
            let Some(oldest) = eviction::oldest_to_drop(&cache.entries) else {
                break;
            };
            cache.remove(oldest);
        }
        Ok(cache)
    }

    /// The file of this cache.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encode_entries(&self.entries)
    }

    /// The entries, ascending by `PeerId` bytes.
    #[must_use]
    pub fn entries(&self) -> &[CacheEntry] {
        &self.entries
    }

    /// Records `success` at `now_ms`: a known peer is refreshed in place, a new
    /// one takes free room, a stale entry's place, or waits for a test dial.
    pub fn record_success(&mut self, success: VerifiedOutbound, now_ms: u64) -> CacheWrite {
        let VerifiedOutbound { peer, addresses } = success;
        self.admit(
            CacheEntry {
                peer_id: peer,
                addresses,
                last_success_ms: now_ms,
                failed_dials: 0,
            },
            now_ms,
        )
    }

    /// Counts a failed dial against each of `failed` that is cached, but only
    /// when another dial of the same round authenticated: a node that is offline
    /// burns no entry.
    pub fn record_failed_round(&mut self, failed: &[PeerId], round_authenticated: bool) {
        if !round_authenticated {
            return;
        }
        for entry in &mut self.entries {
            if failed.contains(&entry.peer_id) {
                entry.failed_dials = entry.failed_dials.saturating_add(1);
            }
        }
    }

    /// The addresses to dial at `now_ms`, live entries before stale ones, each
    /// pinned to its entry's `PeerId`; an address the dial filter refuses is
    /// skipped.
    #[must_use]
    pub fn dial_plan(&self, now_ms: u64) -> Vec<Multiaddr> {
        plan::dial_plan(&self.entries, now_ms, self.policy)
    }

    /// The addresses to dial for the entry of `peer`, pinned to it; an address
    /// the dial filter refuses is skipped. Empty when `peer` has no entry.
    #[must_use]
    pub fn dial_addresses_of(&self, peer: PeerId) -> Vec<Multiaddr> {
        self.entries
            .iter()
            .find(|entry| entry.peer_id == peer)
            .map(|entry| plan::dialable_addresses(entry, self.policy).collect())
            .unwrap_or_default()
    }

    /// Settles the test dial of `candidate`: it stays and the waiting newcomer
    /// is dropped when it [answered](TestDialOutcome::Answered), and leaves for
    /// the newcomer when it [failed](TestDialOutcome::Failed). `None` when no
    /// test dial of `candidate` is pending.
    pub fn resolve_test_dial(
        &mut self,
        candidate: PeerId,
        outcome: TestDialOutcome,
        now_ms: u64,
    ) -> Option<CacheWrite> {
        let pending = self.pending.finish(candidate)?;
        Some(match outcome {
            TestDialOutcome::Answered => {
                if let Some(entry) = self.entries.iter_mut().find(|e| e.peer_id == candidate) {
                    entry.last_success_ms = now_ms;
                    entry.failed_dials = 0;
                }
                CacheWrite::Dropped
            }
            TestDialOutcome::Failed => {
                // A success recorded since the test dial started proves the
                // candidate answers: it stays and the newcomer is dropped.
                if self
                    .entries
                    .iter()
                    .any(|e| e.peer_id == candidate && e.last_success_ms >= pending.started_ms())
                {
                    return Some(CacheWrite::Dropped);
                }
                self.remove(candidate);
                self.admit(pending.newcomer, now_ms)
            }
        })
    }

    /// Fails every test dial that started `timeout_ms` or more before `now_ms`
    /// (the handshake timeout of the dial), and returns what each did.
    pub fn expire_test_dials(&mut self, now_ms: u64, timeout_ms: u64) -> Vec<CacheWrite> {
        self.pending
            .expired(now_ms, timeout_ms)
            .into_iter()
            .filter_map(|candidate| {
                self.resolve_test_dial(candidate, TestDialOutcome::Failed, now_ms)
            })
            .collect()
    }

    fn admit(&mut self, fresh: CacheEntry, now_ms: u64) -> CacheWrite {
        if let Some(position) = self.entries.iter().position(|e| e.peer_id == fresh.peer_id) {
            // The group is the first address. A refresh that would move the
            // entry into a group that is already full keeps the old addresses,
            // so no group ever holds more than its share and the file always
            // decodes.
            let moves_into_full_group = group_of(&self.entries[position]) != group_of(&fresh)
                && eviction::group_is_full_without(
                    &self.entries,
                    self.cap,
                    group_of(&fresh),
                    fresh.peer_id,
                );
            let known = &mut self.entries[position];
            if !moves_into_full_group {
                known.addresses = fresh.addresses;
            }
            known.last_success_ms = fresh.last_success_ms;
            known.failed_dials = 0;
            return CacheWrite::Written;
        }
        match eviction::choose(&self.entries, self.cap, group_of(&fresh), now_ms) {
            Choice::Free => {
                self.insert(fresh);
                CacheWrite::Written
            }
            Choice::Evict(victim) => {
                self.remove(victim);
                self.insert(fresh);
                CacheWrite::Replaced(victim)
            }
            Choice::Candidate(candidate) => self.wait_for_test_dial(candidate, fresh, now_ms),
        }
    }

    fn wait_for_test_dial(
        &mut self,
        candidate: PeerId,
        newcomer: CacheEntry,
        now_ms: u64,
    ) -> CacheWrite {
        let last_success_ms = self
            .entries
            .iter()
            .find(|entry| entry.peer_id == candidate)
            .map_or(u64::MAX, |entry| entry.last_success_ms);
        if !self.pending.may_start(candidate, last_success_ms, now_ms) {
            return CacheWrite::Dropped;
        }
        self.pending.start(candidate, newcomer, now_ms);
        CacheWrite::TestDial { candidate }
    }

    fn insert(&mut self, entry: CacheEntry) {
        self.entries.push(entry);
        self.entries
            .sort_by_cached_key(|entry| entry.peer_id.to_bytes());
    }

    fn remove(&mut self, peer: PeerId) {
        self.entries.retain(|entry| entry.peer_id != peer);
    }
}

#[cfg(test)]
mod tests;
