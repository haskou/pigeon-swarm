// SPDX-License-Identifier: AGPL-3.0-only
//! The unknown-source share (ADR 0021 section 2.7).
//!
//! **Why.** The source prefix of a stored blob lives in memory only, so after a restart
//! the node holds blobs whose writer it cannot name. If the accounting started at
//! zero, an attacker would gain one full allowance per restart. Instead the bytes
//! restored from disk count as one *unknown-source share*: every prefix's allowance
//! shrinks by it until those blobs are confirmed, expire or are purged.
//!
//! **The rule.** With `U` the restored bytes with no known writer still stored, the cap
//! of a level becomes `cap - min(U, cap - floor)` ([`allowance_at`]): never below the floor
//! of the level (one largest bucket blob at the base and the `/48`, four at the `/32`), so
//! a stranger is never locked out, and one source holds at most `cap + R x floor` at a
//! level after `R` restarts. It applies to the share of a source over all queues (node-wide
//! `U`) and to its sub-cap in one queue (`U` of that queue), at every level of the source
//! (ADR 0021 section 2.0, "IPv6 levels"). The mailbox-slot share calls the same function.
//! Nothing here is written to disk: only sizes.

use std::collections::HashMap;

use pigeon_proto::mailbox_v1::IntroQueueKey;

use super::limits::LARGEST_BUCKET_BYTES;
use crate::connection_gate::{Level, LevelCaps};

/// The cap `cap` of `level` scaled down by `unknown` (bytes, or mailboxes for the slot
/// share), never below the floor of the level: `cap - min(unknown, cap - floor)`.
///
/// The floor is the level rule applied to `base_floor`: `base_floor` at the base and the
/// `/48`, four times it at the `/32`, and never above `cap`. Every limiter that counts an
/// unknown-source share calls this function, at every level.
#[must_use]
pub(crate) fn allowance_at(level: Level, cap: u64, base_floor: u64, unknown: u64) -> u64 {
    let floor = LevelCaps::from_share(base_floor, None).of(level).min(cap);
    cap - unknown.min(cap - floor)
}

/// The bytes restored from disk whose writer is unknown, node-wide and per
/// queue.
#[derive(Default)]
pub(super) struct UnknownShare {
    total: u64,
    per_queue: HashMap<IntroQueueKey, u64>,
}

impl UnknownShare {
    /// Counts a restored blob of `size` bytes in `queue`.
    pub(super) fn add(&mut self, queue: &IntroQueueKey, size: u64) {
        self.total += size;
        *self.per_queue.entry(*queue).or_default() += size;
    }

    /// Gives a restored blob back, when it is confirmed, expires or is purged.
    pub(super) fn drain(&mut self, queue: &IntroQueueKey, size: u64) {
        self.total = self.total.saturating_sub(size);
        if let Some(bytes) = self.per_queue.get_mut(queue) {
            *bytes = bytes.saturating_sub(size);
            if *bytes == 0 {
                self.per_queue.remove(queue);
            }
        }
    }

    /// Bytes of the share over the whole node.
    pub(super) const fn total(&self) -> u64 {
        self.total
    }

    /// What a source may hold over all queues at `level`, given its `cap` there.
    pub(super) fn prefix_allowance(&self, level: Level, cap: u64) -> u64 {
        allowance_at(level, cap, LARGEST_BUCKET_BYTES, self.total)
    }

    /// What a source may hold in `queue` at `level`, given its `sub_cap` there.
    pub(super) fn queue_allowance(&self, queue: &IntroQueueKey, level: Level, sub_cap: u64) -> u64 {
        allowance_at(
            level,
            sub_cap,
            LARGEST_BUCKET_BYTES,
            self.per_queue.get(queue).copied().unwrap_or(0),
        )
    }
}
