// SPDX-License-Identifier: AGPL-3.0-only
//! What the intro queues hold, in memory (ADR 0021 section 2.7): the bytes and
//! blobs of each queue, the bytes of each slice of the budget, the bytes each
//! source prefix holds unconfirmed over all queues, and the bytes and blobs it
//! holds in each one queue.
//!
//! **The source prefix lives here and nowhere else.** The tables of prefix to
//! bytes, of prefix and queue to bytes and blobs, and of blob to prefix and
//! size are never written to disk, so a stolen disk shows no blob-to-source
//! link (ADR 0014 section 2.7).
//!
//! **A restart does not give a fresh allowance.** The queue and slice totals
//! are restored from the stored blobs ([`Ledger::restore`]), and those blobs,
//! whose writer is unknown, count as one unknown-source share that scales down
//! every allowance (module `unknown_share`; spec section 4, "Residuals become
//! code fixes"). The share drains as its blobs are released.
//!
//! **The linking reserve is earmarked** (module `earmark`): a live temporary
//! queue holds 256 KiB of it, so the reserve admits a write of another queue
//! only while it keeps those earmarks free ([`Ledger::earmark`]).
//!
//! **A read changes nothing here.** The share of a prefix is released only by
//! [`Ledger::release`], which the confirm, the expiry and the purge call: a
//! read does not delete a blob (spec section 4.5), so releasing on read would
//! let a prefix refill its share without limit.

use std::collections::HashMap;

use pigeon_proto::mailbox_v1::IntroQueueKey;

use super::{
    earmark::{EARMARK_BYTES, Earmarks},
    limits::IntroLimits,
    store::IntroBlobId,
    unknown_share::UnknownShare,
};
use crate::connection_gate::SourcePrefix;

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
    /// The source prefix holds its share of the budget over all queues.
    PrefixShareFull,
    /// The source prefix holds its sub-cap in this queue: no more bytes, or no
    /// more blobs, of it.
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
    prefix_bytes: HashMap<SourcePrefix, u64>,
    prefix_queues: HashMap<(SourcePrefix, IntroQueueKey), QueueUse>,
    owners: HashMap<IntroBlobId, Held>,
    unknown: UnknownShare,
    earmarks: Earmarks,
}

/// A stored blob the ledger counts: its size and the prefix that wrote it, or
/// `None` when it was restored from disk and the writer is unknown.
#[derive(Clone, Copy)]
struct Held {
    writer: Option<SourcePrefix>,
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
            prefix_bytes: HashMap::new(),
            prefix_queues: HashMap::new(),
            owners: HashMap::new(),
            unknown: UnknownShare::default(),
            earmarks: Earmarks::default(),
        }
    }

    /// Whether a blob of `size` bytes from `prefix` fits, checked in the order
    /// of ADR 0021 section 2.7: the queue caps (blobs and bytes), the prefix's
    /// sub-cap in this queue, the prefix's share over all queues, then the
    /// slice of the budget. The sub-cap and the share are scaled down by the
    /// unknown-source share of a restart (module `unknown_share`). Changes
    /// nothing.
    ///
    /// # Errors
    /// The first [`Refusal`] that applies.
    pub fn admit(
        &self,
        queue: &IntroQueueKey,
        kind: QueueKind,
        prefix: SourcePrefix,
        size: u64,
    ) -> Result<(), Refusal> {
        let used = self.queues.get(queue).copied().unwrap_or_default();
        if used.blobs >= self.limits.max_blobs_per_queue()
            || used.bytes.saturating_add(size) > self.limits.queue_cap_bytes()
        {
            return Err(Refusal::QueueFull);
        }
        let in_queue = self
            .prefix_queues
            .get(&(prefix, *queue))
            .copied()
            .unwrap_or_default();
        let queue_allowance = self
            .unknown
            .queue_allowance(queue, self.limits.prefix_queue_cap_bytes());
        if in_queue.blobs >= self.limits.prefix_queue_max_blobs()
            || in_queue.bytes.saturating_add(size) > queue_allowance
        {
            return Err(Refusal::PrefixQueueFull);
        }
        let held = self.prefix_bytes.get(&prefix).copied().unwrap_or(0);
        let share_allowance = self
            .unknown
            .prefix_allowance(self.limits.prefix_share_cap_bytes());
        if held.saturating_add(size) > share_allowance {
            return Err(Refusal::PrefixShareFull);
        }
        // A write into an earmarked queue first fills its own earmark, which
        // the slice has committed already.
        let absorbed = self.earmarks.absorbed(queue, used.bytes, size);
        let new_bytes = size - absorbed;
        if self.slice_committed(kind).saturating_add(new_bytes) > self.slice_cap(kind) {
            return Err(Refusal::BudgetFull);
        }
        Ok(())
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

    /// Records a stored blob and the prefix that wrote it.
    pub fn record(
        &mut self,
        id: IntroBlobId,
        queue: &IntroQueueKey,
        kind: QueueKind,
        prefix: SourcePrefix,
        size: u64,
    ) {
        self.count(queue, kind, size);
        *self.prefix_bytes.entry(prefix).or_default() += size;
        let in_queue = self.prefix_queues.entry((prefix, *queue)).or_default();
        in_queue.blobs += 1;
        in_queue.bytes += size;
        self.owners.insert(
            id,
            Held {
                writer: Some(prefix),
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
                writer: Some(prefix),
                size: owned,
            }) => self.release_known(prefix, queue, owned),
            Some(Held {
                writer: None,
                size: owned,
            }) => self.unknown.drain(queue, owned),
            None => {}
        }
    }

    fn release_known(&mut self, prefix: SourcePrefix, queue: &IntroQueueKey, owned: u64) {
        if let Some(held) = self.prefix_bytes.get_mut(&prefix) {
            *held = held.saturating_sub(owned);
            if *held == 0 {
                self.prefix_bytes.remove(&prefix);
            }
        }
        if let Some(in_queue) = self.prefix_queues.get_mut(&(prefix, *queue)) {
            in_queue.blobs = in_queue.blobs.saturating_sub(1);
            in_queue.bytes = in_queue.bytes.saturating_sub(owned);
            if in_queue.blobs == 0 {
                self.prefix_queues.remove(&(prefix, *queue));
            }
        }
    }

    /// Bytes `prefix` holds unconfirmed in `queue`.
    #[must_use]
    pub fn prefix_queue_bytes(&self, prefix: SourcePrefix, queue: &IntroQueueKey) -> u64 {
        self.prefix_queues
            .get(&(prefix, *queue))
            .map_or(0, |used| used.bytes)
    }

    /// Bytes restored from disk with no known writer that are still stored:
    /// the unknown-source share.
    #[must_use]
    pub fn unknown_source_bytes(&self) -> u64 {
        self.unknown.total()
    }

    /// Bytes `prefix` holds unconfirmed.
    #[must_use]
    pub fn prefix_bytes(&self, prefix: SourcePrefix) -> u64 {
        self.prefix_bytes.get(&prefix).copied().unwrap_or(0)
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
