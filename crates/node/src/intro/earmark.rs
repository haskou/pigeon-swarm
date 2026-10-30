// SPDX-License-Identifier: AGPL-3.0-only
//! The earmark of the linking reserve (ADR 0021 section 2.7, ADR 0025 section
//! 2.10 and R8): every live temporary linking queue holds 256 KiB of the
//! reserve for its provisioning, whatever other queues have written.
//!
//! **Why.** The cap on live invitations only counts them. Four source prefixes
//! that write their share of blobs into their own temporary queues could fill
//! the reserve while the count still admitted a user's invitation, and the
//! provisioning then failed at `PutIntro` after the user typed the password.
//!
//! **The rule.** A queue is *committed* for the larger of its stored bytes and
//! its earmark. The reserve admits a write, or an invitation, only while the
//! sum of those commitments stays inside it. A queue that has not used its
//! earmark therefore always finds the room to write up to it, and an invitation
//! is refused at publish when 256 KiB of the reserve is not free.
//!
//! The commitment above the stored bytes (the *gap*) is kept as one running
//! total, so a write costs a constant amount of work whatever the reserve is.
//! Nothing here is written to disk: a restart deletes every linking row and
//! starts without earmarks.

use std::collections::HashSet;

use pigeon_proto::mailbox_v1::{IntroQueueKey, limits::MAX_BLOB_BYTES};

/// What one live linking queue holds of the reserve: the largest blob of a
/// temporary queue, the padded provisioning of 256 KiB (ADR 0025 section
/// 2.8.1; ADR 0021 section 2.7).
pub const EARMARK_BYTES: u64 = MAX_BLOB_BYTES as u64;

/// The queues that hold an earmark and how much of it they have not used yet.
#[derive(Default)]
pub(super) struct Earmarks {
    queues: HashSet<IntroQueueKey>,
    /// Sum over the earmarked queues of `EARMARK_BYTES - min(stored, EARMARK_BYTES)`.
    gap_bytes: u64,
}

impl Earmarks {
    /// The part of the earmark a queue with `stored_bytes` has not used.
    const fn gap_of(stored_bytes: u64) -> u64 {
        EARMARK_BYTES.saturating_sub(stored_bytes)
    }

    /// The reserve bytes held for earmarks and not yet filled by their queues.
    pub(super) const fn gap_bytes(&self) -> u64 {
        self.gap_bytes
    }

    /// Whether `queue` holds an earmark.
    pub(super) fn contains(&self, queue: &IntroQueueKey) -> bool {
        self.queues.contains(queue)
    }

    /// Earmarks `queue`, which stores `stored_bytes` already. Returns `false`
    /// and changes nothing when it holds one.
    pub(super) fn add(&mut self, queue: IntroQueueKey, stored_bytes: u64) -> bool {
        if !self.queues.insert(queue) {
            return false;
        }
        self.gap_bytes += Self::gap_of(stored_bytes);
        true
    }

    /// Gives the earmark of `queue` back, which stores `stored_bytes`.
    pub(super) fn remove(&mut self, queue: &IntroQueueKey, stored_bytes: u64) {
        if self.queues.remove(queue) {
            self.gap_bytes = self.gap_bytes.saturating_sub(Self::gap_of(stored_bytes));
        }
    }

    /// How much of the earmark of `queue` a write of `size` bytes fills, given
    /// the `stored_bytes` it holds: those bytes were already committed.
    pub(super) fn absorbed(&self, queue: &IntroQueueKey, stored_bytes: u64, size: u64) -> u64 {
        if self.contains(queue) {
            size.min(Self::gap_of(stored_bytes))
        } else {
            0
        }
    }

    /// Records that `queue` went from `before` to `after` stored bytes.
    pub(super) fn moved(&mut self, queue: &IntroQueueKey, before: u64, after: u64) {
        if !self.contains(queue) {
            return;
        }
        self.gap_bytes = self
            .gap_bytes
            .saturating_sub(Self::gap_of(before))
            .saturating_add(Self::gap_of(after));
    }
}
