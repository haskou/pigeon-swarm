// SPDX-License-Identifier: AGPL-3.0-only
//! The unknown-source share (ADR 0021 section 2.7, Q11; user decision
//! 2026-10-30 and 2026-10-31, backlog audit Q2 option F).
//!
//! **Why.** The source prefix of a stored blob lives in memory only, so after a
//! restart the node holds blobs whose writer it cannot name. If the accounting
//! simply started at zero, an attacker would gain one full allowance per
//! restart. Instead the bytes restored from disk count as one *unknown-source
//! share*: the allowance of every prefix shrinks by it until those blobs are
//! confirmed, expire or are purged.
//!
//! **The rule.** With `U` the restored bytes with no known writer that are
//! still stored, an allowance `cap` becomes
//! `cap - min(U, cap - 256 KiB)`: it never drops below one largest-bucket blob,
//! so a stranger is never locked out for the whole life of the restored blobs
//! (up to 30 days), and the bytes one prefix can hold on the node after `R`
//! restarts stay inside `cap + R x 256 KiB`. It is applied to the share of a
//! prefix over all queues (with the node-wide `U`) and to the sub-cap of a
//! prefix in one queue (with the `U` of that queue), for both slices of the
//! budget.
//!
//! Nothing here is written to disk, and no prefix is involved: only sizes.

use std::collections::HashMap;

use pigeon_proto::mailbox_v1::IntroQueueKey;

use super::limits::LARGEST_BUCKET_BYTES;

/// `cap` scaled down by `unknown` bytes, never below one largest blob.
///
/// `cap` must be at least 256 KiB (the limits validation guarantees it for
/// both caps this is called with).
#[must_use]
pub(super) fn scaled_allowance(cap: u64, unknown: u64) -> u64 {
    cap - unknown.min(cap.saturating_sub(LARGEST_BUCKET_BYTES))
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

    /// What one prefix may hold over all queues, given its `cap`.
    pub(super) fn prefix_allowance(&self, cap: u64) -> u64 {
        scaled_allowance(cap, self.total)
    }

    /// What one prefix may hold in `queue`, given its `sub_cap`.
    pub(super) fn queue_allowance(&self, queue: &IntroQueueKey, sub_cap: u64) -> u64 {
        scaled_allowance(sub_cap, self.per_queue.get(queue).copied().unwrap_or(0))
    }
}
