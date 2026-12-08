// SPDX-License-Identifier: AGPL-3.0-only
//! The verdict on a text kept as a pending row (ADR 0021 section 2.6.2, "Pending"), pure:
//! [`verdict`] reads the facts the caller loaded and returns what to do with the row now. The
//! checks run in this order, the cheapest and most local first, and nothing is sealed before every
//! one of them passes:
//!
//! 1. the account of the row is no contact any more: [`PendingVerdict::Drop`] with `ContactGone`;
//! 2. the device id of the row has no active holder in the stored list, or another key holds it
//!    than the one the row was kept for: [`PendingVerdict::Drop`] with `DeviceNotActive`;
//! 3. the history row that holds the text is gone: [`PendingVerdict::Drop`] with `HistoryGone`;
//! 4. the row is past its age limit: [`PendingVerdict::Expire`], before the send gate and before
//!    any node is asked, so a gate that never opens cannot keep the row for ever;
//! 5. the send gate is closed: [`PendingVerdict::Stay`], the row is looked at again at the next
//!    drain.
//!
//! What follows [`PendingVerdict::Move`] needs a node or the store and stays with the caller in
//! the `sdk`: the own device is not removed (read before this verdict), the list fetch that
//! proves the card is of the account of the row, the route and the seal of each device, and the
//! move of the row to a queued copy, which the store checks again. Every `match` here lists its
//! variants (`wildcard_enum_match_arm` is denied on each).

use super::{settings::OutboxSettings, state::DropReason};

pub use super::reseal::{Gate, Holder};

/// Whether the history row that holds the text of the pending row is there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Text {
    /// No row, or a row that is not a sent message.
    Gone,
    /// The row is there and is a sent message.
    Present,
}

/// The facts of one pending row, loaded by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingFacts {
    /// When the text was sent and its row written, in unix seconds: the time of the pending row.
    pub enqueued_at: u64,
    /// The injected time now, in unix seconds.
    pub now: u64,
    /// What the stored contact says about the device of the row.
    pub holder: Holder,
    /// The history row of the text.
    pub text: Text,
    /// The send gate of the contact.
    pub gate: Gate,
}

/// What to do with a pending row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingVerdict {
    /// Every local check passed: the row may be sealed and moved to the queue.
    Move,
    /// The row is past its age limit: it ends as `Failed(Expired)`, nothing is sealed.
    Expire,
    /// The row is removed for this reason; nothing is sealed.
    Drop(DropReason),
    /// The send gate is closed: the row stays pending.
    Stay,
}

/// The verdict on the pending row of `facts`, with the age limit of `settings`. The order of the
/// checks is in the module documentation.
#[must_use]
#[deny(clippy::wildcard_enum_match_arm)]
pub fn verdict(settings: &OutboxSettings, facts: &PendingFacts) -> PendingVerdict {
    match facts.holder {
        Holder::ContactGone => return PendingVerdict::Drop(DropReason::ContactGone),
        Holder::NotActive => return PendingVerdict::Drop(DropReason::DeviceNotActive),
        Holder::Active => {}
    }
    match facts.text {
        Text::Gone => return PendingVerdict::Drop(DropReason::HistoryGone),
        Text::Present => {}
    }
    if settings.is_expired(facts.enqueued_at, facts.now) {
        return PendingVerdict::Expire;
    }
    match facts.gate {
        Gate::Closed => PendingVerdict::Stay,
        Gate::Open => PendingVerdict::Move,
    }
}

#[cfg(test)]
mod tests;
