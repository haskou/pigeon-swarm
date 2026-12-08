// SPDX-License-Identifier: AGPL-3.0-only
//! The verdict on a text kept as a pending row (ADR 0021 section 2.6.2, "Pending"), pure:
//! [`verdict`] reads the facts the caller loaded and returns what to do with the row now. The
//! checks run in this order, the cheapest and most local first, and nothing is sealed before every
//! one of them passes:
//!
//! 1. the history row that holds the text is gone: [`PendingVerdict::Drop`] with `HistoryGone`;
//! 2. the row is past its age limit: [`PendingVerdict::Expire`], before the send gate and before
//!    any node is asked, so a gate that never opens cannot keep the row for ever;
//! 3. the send gate is closed: [`PendingVerdict::Stay`], the row is looked at again at the next
//!    drain.
//!
//! These are the checks of `tail_verdict` in `reseal.rs`, which the verdict on a re-seal runs too.
//! The contact being gone and the device having no active holder (or another key holding it) end
//! the row before this verdict is asked: the caller reads the active holders of the stored
//! contact. What follows [`PendingVerdict::Move`] needs a node or the store and stays with the
//! caller in the `sdk`: the own device is not removed (read before this verdict), the list fetch
//! that proves the card is of the account of the row, the route and the seal of each device, and
//! the move of the row to a queued copy, which the store checks again. Every `match` here lists its
//! variants (`wildcard_enum_match_arm` is denied on each).

use super::{
    reseal::{TailVerdict, tail_verdict},
    settings::OutboxSettings,
    state::DropReason,
};

pub use super::reseal::{Gate, HistoryRow};

/// The facts of one pending row, loaded by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingFacts {
    /// The injected time now, in unix seconds.
    pub now: u64,
    /// The history row of the text, written when the text was sent: the time of the pending row.
    pub history: HistoryRow,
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
    match tail_verdict(settings, facts.history, facts.gate, facts.now) {
        TailVerdict::Drop(reason) => PendingVerdict::Drop(reason),
        TailVerdict::Expire => PendingVerdict::Expire,
        TailVerdict::WaitForGate => PendingVerdict::Stay,
        TailVerdict::Clear => PendingVerdict::Move,
    }
}

#[cfg(test)]
mod tests;
