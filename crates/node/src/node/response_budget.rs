// SPDX-License-Identifier: AGPL-3.0-only
//! The ledger of answers in flight that both protocols reserve from (ADR 0021
//! section 2.14): how many bytes of answers the node holds at once, in all and
//! for each source prefix at its base prefix, its `/48` and its `/32`.
//!
//! An answer is reserved **on the loop, after the class slot and before the job
//! is spawned**, from the global budget and from the share of the source prefix
//! of the caller, both or neither. The reserve is a [`ResponseHold`] that goes
//! with the answer to the codec and is dropped when the write ends or its future
//! is dropped, so a reader that does not read keeps its reserve until the
//! request timeout and never longer. What an answer of each kind of request
//! weighs is the part of each protocol (`super::mailbox_budget`,
//! `super::directory_budget`); the rule of the ledger is this one.
//!
//! The caps of the levels are derived from the share of a base prefix under the budget
//! ([`LevelCaps::from_share`], ADR 0021 section 2.0, "IPv6 levels"); the rule that counts and releases every level is
//! [`SourceLevels`]. A caller without a source prefix (an address the node cannot map)
//! has a bucket of its own, shared by every such caller: never "no limit".

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pigeon_net::budget::{ByteBudget, Reserve};

#[cfg(test)]
use crate::connection_gate::Level;
use crate::connection_gate::{LevelCaps, SourceKeys, SourceLevels};

/// What the source prefixes hold of the response budget, and the most one may hold at each
/// level.
#[derive(Debug)]
struct PrefixShares {
    caps: LevelCaps,
    held: Mutex<SourceLevels<u64>>,
}

impl PrefixShares {
    fn lock(&self) -> MutexGuard<'_, SourceLevels<u64>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds `bytes` to what `source` holds at every level, unless that is over the cap of
    /// a level: no level is charged then.
    fn try_add(self: &Arc<Self>, source: Option<SourceKeys>, bytes: u64) -> Option<ShareReserve> {
        self.lock().try_add(source, &self.caps, bytes).ok()?;
        Some(ShareReserve {
            shares: Arc::clone(self),
            source,
            bytes,
        })
    }
}

/// Bytes held against the share of one source at every level; returned on drop. An
/// entry with nothing held is removed, so a table holds the prefixes that have an answer in
/// flight and no others.
struct ShareReserve {
    shares: Arc<PrefixShares>,
    source: Option<SourceKeys>,
    bytes: u64,
}

impl Drop for ShareReserve {
    fn drop(&mut self) {
        self.shares.lock().subtract(self.source, self.bytes);
    }
}

/// The reserve of one answer in the global budget and in the share of its
/// prefix. Not `Clone`; both return when this is dropped.
#[derive(Debug)]
pub(super) struct ResponseHold {
    _global: Reserve,
    _share: ShareReserve,
}

impl std::fmt::Debug for ShareReserve {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ShareReserve")
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

/// The global response budget of one protocol and the share of each source
/// prefix.
#[derive(Clone, Debug)]
pub(super) struct SharedBudget {
    global: Arc<ByteBudget>,
    shares: Arc<PrefixShares>,
}

impl SharedBudget {
    /// A budget of `total_bytes`, of which one base prefix holds at most
    /// `prefix_share_bytes`; its `/48` holds as much and its `/32` as much as
    /// [`LevelCaps::from_share`] allows under the budget.
    pub(super) fn new(total_bytes: u64, prefix_share_bytes: u64) -> Self {
        Self {
            global: ByteBudget::new(total_bytes),
            shares: Arc::new(PrefixShares {
                caps: LevelCaps::from_share(prefix_share_bytes, Some(total_bytes)),
                held: Mutex::new(SourceLevels::default()),
            }),
        }
    }

    /// Reserves `bytes` of answer for a caller at `source`, or `None` when the
    /// global budget or the share of the prefix has no room for it: a reserve
    /// taken from one and refused by the other goes back at once. Never waits.
    pub(super) fn try_reserve(
        &self,
        source: Option<SourceKeys>,
        bytes: usize,
    ) -> Option<ResponseHold> {
        let global = self.global.try_acquire(bytes)?;
        let share = self.shares.try_add(source, u64::try_from(bytes).ok()?)?;
        Some(ResponseHold {
            _global: global,
            _share: share,
        })
    }

    /// The bytes of the global budget that are free (tests).
    #[cfg(test)]
    pub(super) fn free(&self) -> u64 {
        self.global.free()
    }

    /// How many source prefixes have an entry in the base share table (tests).
    #[cfg(test)]
    pub(super) fn tracked_prefixes(&self) -> usize {
        self.table_sizes()[0]
    }

    /// How many entries the share tables of the base prefix, the `/48` and the `/32` hold
    /// (tests).
    #[cfg(test)]
    pub(super) fn table_sizes(&self) -> [usize; 3] {
        self.shares.lock().entries()
    }

    /// The bytes the base prefix of `source` holds of its share (tests).
    #[cfg(test)]
    pub(super) fn held_by(&self, source: Option<SourceKeys>) -> u64 {
        self.held_at(source, Level::Base)
    }

    /// The bytes `source` holds at `level` (tests).
    #[cfg(test)]
    pub(super) fn held_at(&self, source: Option<SourceKeys>, level: Level) -> u64 {
        self.shares.lock().held_at(source, level)
    }
}
