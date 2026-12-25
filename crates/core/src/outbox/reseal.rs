// SPDX-License-Identifier: AGPL-3.0-only
//! The verdict on a copy a node took and no acknowledgement answered (ADR 0021 section 2.6.2,
//! "Re-seal"), pure: [`verdict`] reads facts the caller loaded and returns what to do with the
//! copy now. The checks run in this order, the cheapest and most local first, and nothing is
//! sealed before every one of them passes:
//!
//! 1. the wait before a re-seal has not passed: [`ResealVerdict::NotDue`] (only the awaiting
//!    record is read);
//! 2. the history row of the text is gone: [`ResealVerdict::Drop`] with `HistoryGone`;
//! 3. the first round only: the message is past its age limit: [`ResealVerdict::Expire`], before
//!    the send gate and before any node but the own mailbox node is asked, so a gate that never
//!    opens cannot stall it;
//! 4. the send gate is closed: [`ResealVerdict::WaitForGate`], the copy stays and is looked at at
//!    the next drain, step 3 ends it later.
//!
//! A copy of the first round that is due early ([`OutboxSettings::is_due_early`]) never expires for
//! that: in step 3 it is [`ResealVerdict::NotDue`] until its own wait has passed, so a new session
//! state never makes a copy fail sooner than the wait does.
//!
//! Steps 2 to 4 are `tail_verdict`, which the verdict on a pending row runs too. A copy of the
//! re-sealed round has no later move than its failure: after step 2 it is
//! [`ResealVerdict::GiveUp`]. The contact being gone and the device having no active holder end
//! the copy before this verdict is asked (the caller drops the copies outside the active
//! holders). What follows a [`ResealVerdict::Reseal`] needs the store or a node and stays with
//! the caller in the `sdk`: the list fetch of the first send after an open (a revoked key drops
//! the copy), the queued caps (a full queue ends the copy as failed; a copy that is due early stays
//! awaiting), the route and the seal; any of them that fails rolls the seal back and leaves the
//! awaiting record.
//! A verdict that rests on the missing acknowledgement also waits until the own mailbox was read
//! to empty (`super::inbox_read`).
//! Every `match` here lists its variants (`wildcard_enum_match_arm` is denied on each).

use super::{
    settings::OutboxSettings,
    state::{DropReason, Round},
    timing::AckWait,
};

/// Whether the history row that holds the text of a copy or a pending row is there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryRow {
    /// No row, or a row that is not a sent message.
    Gone,
    /// The row is there, written at `written_at` (unix seconds).
    Written {
        /// The time the message was sent and its row written, in unix seconds.
        written_at: u64,
    },
}

/// Whether the send gate lets a send to the account go (a contact whose identity changed and
/// that the user verified keeps its copies queued).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// A send may go.
    Open,
    /// A send is refused for now.
    Closed,
}

/// The facts of one copy awaiting its acknowledgement, loaded by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResealFacts {
    /// The round of the copy.
    pub round: Round,
    /// When a node took the copy and when it is due, as stored with it.
    pub wait: AckWait,
    /// The injected time now, in unix seconds.
    pub now: u64,
    /// The history row of the text.
    pub history: HistoryRow,
    /// The send gate of the contact.
    pub gate: Gate,
}

/// What to do with a copy awaiting its acknowledgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResealVerdict {
    /// The wait has not passed, or the copy is due early and past its age limit: nothing to do yet.
    NotDue,
    /// The copy is removed for this reason; nothing is sent.
    Drop(DropReason),
    /// The message is past its age limit: the copy ends as `Failed(Expired)`, nothing is sealed.
    Expire,
    /// The re-sealed round got no acknowledgement either: the copy fails, with the reason the
    /// caller reads from the grants it holds ([`super::state::Unconfirmed::of_grant`]).
    GiveUp,
    /// The send gate is closed: the copy stays awaiting.
    WaitForGate,
    /// Every local check passed: the copy is sealed again, once.
    Reseal,
}

/// The verdict on the copy of `facts`, with the age limit and the wait of `settings`. The order
/// of the checks is in the module documentation.
#[must_use]
#[deny(clippy::wildcard_enum_match_arm)]
pub fn verdict(settings: &OutboxSettings, facts: &ResealFacts) -> ResealVerdict {
    if !settings.is_reseal_due(facts.wait, facts.now) {
        return ResealVerdict::NotDue;
    }
    let early = settings.is_due_early(facts.round, facts.wait, facts.now);
    match (
        facts.round,
        tail_verdict(settings, facts.history, facts.gate, facts.now),
    ) {
        (Round::First, TailVerdict::Expire) if early => ResealVerdict::NotDue,
        (Round::First | Round::Reseal, TailVerdict::Drop(reason)) => ResealVerdict::Drop(reason),
        (Round::Reseal, TailVerdict::Expire | TailVerdict::WaitForGate | TailVerdict::Clear) => {
            ResealVerdict::GiveUp
        }
        (Round::First, TailVerdict::Expire) => ResealVerdict::Expire,
        (Round::First, TailVerdict::WaitForGate) => ResealVerdict::WaitForGate,
        (Round::First, TailVerdict::Clear) => ResealVerdict::Reseal,
    }
}

/// What the checks that a copy and a pending row share conclude.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TailVerdict {
    /// The history row is gone: the copy or row is removed for this reason.
    Drop(DropReason),
    /// The message is past its age limit.
    Expire,
    /// The send gate is closed.
    WaitForGate,
    /// Every one of these checks passed.
    Clear,
}

/// The checks after the wait, in order: the history row, the age limit, then the send gate. The
/// age is measured from the time the history row was written, `now` being in unix seconds.
#[deny(clippy::wildcard_enum_match_arm)]
pub(super) fn tail_verdict(
    settings: &OutboxSettings,
    history: HistoryRow,
    gate: Gate,
    now: u64,
) -> TailVerdict {
    let written_at = match history {
        HistoryRow::Gone => return TailVerdict::Drop(DropReason::HistoryGone),
        HistoryRow::Written { written_at } => written_at,
    };
    if settings.is_expired(written_at, now) {
        return TailVerdict::Expire;
    }
    match gate {
        Gate::Closed => TailVerdict::WaitForGate,
        Gate::Open => TailVerdict::Clear,
    }
}

#[cfg(test)]
mod tests;
