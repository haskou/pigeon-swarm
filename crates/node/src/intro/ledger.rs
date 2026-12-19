// SPDX-License-Identifier: AGPL-3.0-only
//! What the intro queues hold, in memory (ADR 0021 section 2.7): the bytes and blobs of each
//! queue, the bytes of each slice of the budget, and the bytes each source holds unconfirmed
//! over all queues, in the linking reserve and in each one queue.
//!
//! **A source counts at every level it has** (ADR 0021 section 2.0, "IPv6 levels"): a native
//! IPv6 source at its base prefix, its `/48` and its `/32`, any other at its base prefix.
//! Every level is checked before any is charged ([`Ledger::admit`], then [`Ledger::record`]),
//! a release gives back at every level, and a table holds no zero entry.
//!
//! **The source prefix lives here and nowhere else**: the tables are never written to disk, so
//! a stolen disk shows no blob-to-source link (ADR 0014 section 2.7).
//!
//! **A restart does not give a fresh allowance.** Totals are restored from the stored blobs
//! ([`Ledger::restore`]); those blobs, whose writer is unknown, count as one unknown-source
//! share that scales down every allowance (module `unknown_share`). **The linking reserve is
//! earmarked** (module `earmark`, [`Ledger::earmark`]).
//!
//! **A read changes nothing here.** A prefix's share is released only by [`Ledger::release`]
//! (confirm, expiry, purge), because a read deletes nothing (spec section 4.5).

use std::collections::HashMap;

use pigeon_proto::mailbox_v1::IntroQueueKey;

use super::{
    earmark::{EARMARK_BYTES, Earmarks},
    limits::IntroLimits,
    store::IntroBlobId,
    unknown_share::UnknownShare,
};
use crate::connection_gate::{Level, SourceKeys, SourceLevels, SourcePrefix};

/// Which slice of the budget a queue draws on (ADR 0021 section 2.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueKind {
    /// A device's queue, written by strangers: draws on the budget without the
    /// linking reserve.
    Stranger,
    /// A temporary linking queue: draws on the linking reserve only.
    Linking,
}

impl QueueKind {
    const fn index(self) -> usize {
        match self {
            Self::Stranger => 0,
            Self::Linking => 1,
        }
    }
}

/// Why a write does not fit. The caller answers all of them `QUOTA_EXCEEDED`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The queue holds its maximum blobs or bytes.
    QueueFull,
    /// The source holds its share of the budget over all queues, or of the
    /// linking reserve, at one of its levels.
    PrefixShareFull,
    /// The source holds its sub-cap in this queue at one of its levels: no
    /// more bytes, or no more blobs, of it.
    PrefixQueueFull,
    /// The slice of the budget (the reserve for a linking queue) is full.
    BudgetFull,
}

#[derive(Clone, Copy, Default)]
struct QueueUse {
    blobs: u32,
    bytes: u64,
}

/// The accounting of the intro queues. See the module documentation.
pub struct Ledger {
    limits: IntroLimits,
    queues: HashMap<IntroQueueKey, QueueUse>,
    slice_bytes: [u64; 2],
    /// Bytes each source holds over all queues, per level.
    prefix_bytes: SourceLevels<u64>,
    /// Bytes each source holds in the linking reserve, per level.
    linking_prefix_bytes: SourceLevels<u64>,
    /// What each source holds in each queue, per level (`None` is no blob).
    prefix_queues: HashMap<IntroQueueKey, SourceLevels<Option<QueueUse>>>,
    owners: HashMap<IntroBlobId, Held>,
    unknown: UnknownShare,
    earmarks: Earmarks,
}

/// A stored blob the ledger counts: its size and the source that wrote it, or
/// `None` when it was restored from disk and the writer is unknown.
#[derive(Clone, Copy)]
struct Held {
    writer: Option<SourceKeys>,
    size: u64,
}

impl Ledger {
    /// An empty ledger under `limits`.
    #[must_use]
    pub fn new(limits: IntroLimits) -> Self {
        Self {
            limits,
            queues: HashMap::new(),
            slice_bytes: [0; 2],
            prefix_bytes: SourceLevels::default(),
            linking_prefix_bytes: SourceLevels::default(),
            prefix_queues: HashMap::new(),
            owners: HashMap::new(),
            unknown: UnknownShare::default(),
            earmarks: Earmarks::default(),
        }
    }

    /// Whether a blob of `size` bytes from `source` fits, checked in the order
    /// of ADR 0021 section 2.7: the queue caps (blobs and bytes), the source's
    /// sub-cap in this queue, its share over all queues (and, in a linking
    /// queue, over the linking reserve), then the slice of the budget. Each of
    /// the three source checks covers every level of the source. The sub-cap and
    /// the share are scaled down by the unknown-source share of a restart
    /// (module `unknown_share`). Changes nothing.
    ///
    /// # Errors
    /// The first [`Refusal`] that applies.
    pub fn admit(
        &self,
        queue: &IntroQueueKey,
        kind: QueueKind,
        source: SourceKeys,
        size: u64,
    ) -> Result<(), Refusal> {
        let used = self.queues.get(queue).copied().unwrap_or_default();
        if used.blobs >= self.limits.max_blobs_per_queue()
            || used.bytes.saturating_add(size) > self.limits.queue_cap_bytes()
        {
            return Err(Refusal::QueueFull);
        }
        self.check_sub_cap(queue, source, size)
            .map_err(|_| Refusal::PrefixQueueFull)?;
        self.check_share(kind, source, size)
            .map_err(|_| Refusal::PrefixShareFull)?;
        // A write into an earmarked queue first fills its own earmark, which
        // the slice has committed already.
        let absorbed = self.earmarks.absorbed(queue, used.bytes, size);
        let new_bytes = size - absorbed;
        if self.slice_committed(kind).saturating_add(new_bytes) > self.slice_cap(kind) {
            return Err(Refusal::BudgetFull);
        }
        Ok(())
    }

    /// The level at which `source` would hold more than its sub-cap of `queue` after a
    /// write of `size` bytes, in bytes or in blobs.
    fn check_sub_cap(
        &self,
        queue: &IntroQueueKey,
        source: SourceKeys,
        size: u64,
    ) -> Result<(), Level> {
        let byte_caps = self.limits.prefix_queue_caps();
        let blob_caps = self.limits.prefix_queue_blob_caps();
        let none = SourceLevels::default();
        let held = self.prefix_queues.get(queue).unwrap_or(&none);
        held.check(Some(source), |level, in_queue| {
            let in_queue = in_queue.unwrap_or_default();
            let allowance = self
                .unknown
                .queue_allowance(queue, level, byte_caps.of(level));
            if u64::from(in_queue.blobs) >= blob_caps.of(level)
                || in_queue.bytes.saturating_add(size) > allowance
            {
                return Err(level);
            }
            Ok(())
        })
    }

    /// The level at which `source` would hold more than its share over all queues after a
    /// write of `size` bytes, or, for a linking queue, more than its share of the reserve.
    fn check_share(&self, kind: QueueKind, source: SourceKeys, size: u64) -> Result<(), Level> {
        let caps = self.limits.prefix_share_caps();
        self.prefix_bytes.check(Some(source), |level, held| {
            let allowance = self.unknown.prefix_allowance(level, caps.of(level));
            if held.saturating_add(size) > allowance {
                return Err(level);
            }
            Ok(())
        })?;
        if kind != QueueKind::Linking {
            return Ok(());
        }
        let reserve_caps = self.limits.linking_share_caps();
        self.linking_prefix_bytes
            .check(Some(source), |level, held| {
                if held.saturating_add(size) > reserve_caps.of(level) {
                    return Err(level);
                }
                Ok(())
            })
    }

    fn slice_cap(&self, kind: QueueKind) -> u64 {
        match kind {
            QueueKind::Stranger => self.limits.stranger_slice_bytes(),
            QueueKind::Linking => self.limits.linking_reserve_bytes(),
        }
    }

    /// What a slice has given out: the stored bytes, and for the linking
    /// reserve also the earmarks their queues have not filled yet.
    fn slice_committed(&self, kind: QueueKind) -> u64 {
        match kind {
            QueueKind::Stranger => self.slice_bytes[kind.index()],
            QueueKind::Linking => {
                self.slice_bytes[kind.index()].saturating_add(self.earmarks.gap_bytes())
            }
        }
    }

    /// Earmarks 256 KiB of the linking reserve for the temporary `queue` (ADR
    /// 0021 section 2.7, ADR 0025 R8). Changes nothing when it holds one
    /// already.
    ///
    /// # Errors
    /// [`Refusal::BudgetFull`] when the reserve does not have 256 KiB free of
    /// stored bytes and other earmarks.
    pub fn earmark(&mut self, queue: &IntroQueueKey) -> Result<(), Refusal> {
        if self.earmarks.contains(queue) {
            return Ok(());
        }
        if !self.has_room_for_earmark() {
            return Err(Refusal::BudgetFull);
        }
        let stored = self.queues.get(queue).map_or(0, |used| used.bytes);
        self.earmarks.add(*queue, stored);
        Ok(())
    }

    /// Whether the linking reserve has 256 KiB free for one more earmark.
    #[must_use]
    pub fn has_room_for_earmark(&self) -> bool {
        self.slice_committed(QueueKind::Linking)
            .saturating_add(EARMARK_BYTES)
            <= self.slice_cap(QueueKind::Linking)
    }

    /// Gives the earmark of `queue` back, when the invitation ends.
    pub fn unearmark(&mut self, queue: &IntroQueueKey) {
        let stored = self.queues.get(queue).map_or(0, |used| used.bytes);
        self.earmarks.remove(queue, stored);
    }

    /// Records a stored blob and the source that wrote it, at every level of
    /// the source. Call it only after [`Ledger::admit`] said yes.
    pub fn record(
        &mut self,
        id: IntroBlobId,
        queue: &IntroQueueKey,
        kind: QueueKind,
        source: SourceKeys,
        size: u64,
    ) {
        self.count(queue, kind, size);
        let source_key = Some(source);
        self.prefix_bytes
            .charge(source_key, |_, held| *held += size);
        if kind == QueueKind::Linking {
            self.linking_prefix_bytes
                .charge(source_key, |_, held| *held += size);
        }
        self.prefix_queues
            .entry(*queue)
            .or_default()
            .charge(source_key, |_, held| {
                let in_queue = held.get_or_insert_with(QueueUse::default);
                in_queue.blobs += 1;
                in_queue.bytes += size;
            });
        self.owners.insert(
            id,
            Held {
                writer: Some(source),
                size,
            },
        );
    }

    /// Counts a stored blob whose writer is unknown: used when the node starts,
    /// since the prefix is never stored. The blob joins the unknown-source
    /// share, which drains when [`Ledger::release`] gives the blob back.
    pub fn restore(&mut self, id: IntroBlobId, queue: &IntroQueueKey, kind: QueueKind, size: u64) {
        self.count(queue, kind, size);
        self.unknown.add(queue, size);
        self.owners.insert(id, Held { writer: None, size });
    }

    /// Counts a stored blob for its queue and its slice of the budget.
    fn count(&mut self, queue: &IntroQueueKey, kind: QueueKind, size: u64) {
        let used = self.queues.entry(*queue).or_default();
        let before = used.bytes;
        used.blobs += 1;
        used.bytes += size;
        self.earmarks.moved(queue, before, before + size);
        self.slice_bytes[kind.index()] += size;
    }

    /// Forgets a blob that was deleted by a confirm, the expiry or a purge, and
    /// gives its bytes back to the queue, the slice and the writer's share. A
    /// restored blob gives its bytes back to the unknown-source share instead.
    pub fn release(&mut self, id: IntroBlobId, queue: &IntroQueueKey, kind: QueueKind, size: u64) {
        if let Some(used) = self.queues.get_mut(queue) {
            let before = used.bytes;
            used.blobs = used.blobs.saturating_sub(1);
            used.bytes = used.bytes.saturating_sub(size);
            let after = used.bytes;
            self.earmarks.moved(queue, before, after);
            if used.blobs == 0 {
                self.queues.remove(queue);
            }
        }
        let slice = &mut self.slice_bytes[kind.index()];
        *slice = slice.saturating_sub(size);
        match self.owners.remove(&id) {
            Some(Held {
                writer: Some(source),
                size: owned,
            }) => self.release_known(source, queue, kind, owned),
            Some(Held {
                writer: None,
                size: owned,
            }) => self.unknown.drain(queue, owned),
            None => {}
        }
    }

    /// Gives `owned` bytes of one blob back at every level of `source`.
    fn release_known(
        &mut self,
        source: SourceKeys,
        queue: &IntroQueueKey,
        kind: QueueKind,
        owned: u64,
    ) {
        let source_key = Some(source);
        let give_back = |_: Level, held: &mut u64| *held = held.saturating_sub(owned);
        self.prefix_bytes.release(source_key, give_back);
        if kind == QueueKind::Linking {
            self.linking_prefix_bytes.release(source_key, give_back);
        }
        let Some(levels) = self.prefix_queues.get_mut(queue) else {
            return;
        };
        levels.release(source_key, |_, held| {
            if let Some(in_queue) = held {
                in_queue.blobs = in_queue.blobs.saturating_sub(1);
                in_queue.bytes = in_queue.bytes.saturating_sub(owned);
                if in_queue.blobs == 0 {
                    *held = None;
                }
            }
        });
        if levels.is_empty() {
            self.prefix_queues.remove(queue);
        }
    }

    /// Bytes restored from disk with no known writer that are still stored:
    /// the unknown-source share.
    #[must_use]
    pub fn unknown_source_bytes(&self) -> u64 {
        self.unknown.total()
    }

    /// Bytes `prefix` holds unconfirmed at the base level.
    #[must_use]
    pub fn prefix_bytes(&self, prefix: SourcePrefix) -> u64 {
        self.prefix_bytes
            .held_at(Some(SourceKeys::single_level(prefix)), Level::Base)
    }

    /// Bytes of the linking reserve given out: the stored blobs plus the
    /// earmarks their queues have not filled (ADR 0025 R8).
    #[must_use]
    pub fn linking_committed_bytes(&self) -> u64 {
        self.slice_committed(QueueKind::Linking)
    }

    /// Bytes held in a slice of the budget.
    #[must_use]
    pub fn slice_bytes(&self, kind: QueueKind) -> u64 {
        self.slice_bytes[kind.index()]
    }
}

/// What the tests read of the tables, level by level.
#[cfg(test)]
impl Ledger {
    /// Bytes `prefix` holds unconfirmed in `queue` at the base level.
    #[must_use]
    pub(crate) fn prefix_queue_bytes(&self, prefix: SourcePrefix, queue: &IntroQueueKey) -> u64 {
        self.prefix_queue_bytes_at(SourceKeys::single_level(prefix), Level::Base, queue)
    }

    /// Bytes `source` holds unconfirmed in `queue` at `level`; zero for a level the source
    /// has no key at.
    #[must_use]
    pub(crate) fn prefix_queue_bytes_at(
        &self,
        source: SourceKeys,
        level: Level,
        queue: &IntroQueueKey,
    ) -> u64 {
        self.prefix_queues
            .get(queue)
            .and_then(|levels| levels.get_at(Some(source), level))
            .map_or(0, |used| used.bytes)
    }

    /// Bytes `source` holds unconfirmed at `level`; zero for a level the source has no key
    /// at.
    #[must_use]
    pub(crate) fn prefix_bytes_at(&self, source: SourceKeys, level: Level) -> u64 {
        self.prefix_bytes.held_at(Some(source), level)
    }

    /// Bytes `source` holds unconfirmed in the linking reserve at `level`.
    #[must_use]
    pub(crate) fn linking_prefix_bytes_at(&self, source: SourceKeys, level: Level) -> u64 {
        self.linking_prefix_bytes.held_at(Some(source), level)
    }

    /// How many entries each level of the source tables holds, in the order base, `/48`,
    /// `/32`: over all queues, in the linking reserve, and in the queues together.
    #[must_use]
    pub fn level_entries(&self) -> [[usize; 3]; 3] {
        let mut in_queues = [0; 3];
        for levels in self.prefix_queues.values() {
            for (total, entries) in in_queues.iter_mut().zip(levels.entries()) {
                *total += entries;
            }
        }
        [
            self.prefix_bytes.entries(),
            self.linking_prefix_bytes.entries(),
            in_queues,
        ]
    }
}
