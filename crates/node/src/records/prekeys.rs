// SPDX-License-Identifier: AGPL-3.0-only
//! The one-time prekey pools of the node (ADR 0014 sections 2.5 to 2.7 and
//! 2.10): what a batch must pass before it is stored (`batch`), the pool tables
//! (`pool`), the limits of the node configuration ([`PrekeyLimits`]) and the
//! rate at which keys are handed out ([`PrekeyRateLimiter`]).
//!
//! **Custody** (section 2.6 rule 1): a pool is held by exactly one node. It is
//! never replicated and never put into a set reconciliation inventory.
//!
//! **Consume on fetch** (rule 2) and the device bundle live in
//! [`bundle`](super::bundle), which owns the transaction in which a key is
//! deleted and handed out.

pub(super) mod batch;
mod limits;
pub(super) mod pool;
mod rate;

#[cfg(test)]
mod batch_tests;
#[cfg(test)]
mod limits_tests;
#[cfg(test)]
mod order_tests;
#[cfg(test)]
mod rate_tests;
#[cfg(test)]
mod retry_tests;

pub use limits::{
    POOL_SIZE_RANGE, PrekeyLimits, PrekeyLimitsError, REQUESTER_BURST_RANGE,
    REQUESTER_PER_HOUR_RANGE, TARGET_PER_HOUR_RANGE,
};
pub use rate::{PrekeyRateLimiter, TargetDevice};

use super::refusal::Refusal;

/// What the node answers to a published batch of one-time prekeys (ADR 0014
/// section 2.2). Each variant is one wire answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "every outcome is an answer to the publisher"]
pub enum PrekeyPublishOutcome {
    /// The batch is stored: `stored` keys are now in the pool and `rejected` of
    /// the batch were not added (an id already in the pool, a repeat in the
    /// batch, or no room under the pool cap).
    Stored {
        /// The pool size now (`PublishPrekeysResponse.stored`).
        stored: u32,
        /// Keys of the batch that were not added.
        rejected: u32,
    },
    /// The batch repeats the floor with a byte-identical body: answered as
    /// applied, nothing changed (section 2.6 rule 3, the device's own retry).
    Identical {
        /// The pool size now.
        stored: u32,
        /// Keys of the original batch that were not added, so a device never
        /// takes a key the node still pools for a rejected one.
        rejected: u32,
    },
    /// `STALE` with `current`: the sequence is at or below the floor, or equal
    /// to it with another body. Said only to a peer that signed with the device
    /// key (the signature is checked before the floor).
    Stale {
        /// The floor, the highest accepted sequence on this node.
        current: u64,
    },
    /// The batch is refused: unknown account, writer not active, or invalid.
    Refused(Refusal),
}
