// SPDX-License-Identifier: AGPL-3.0-only
//! The verdict on a copy a node took and no acknowledgement answered (ADR 0021 section 2.6.2,
//! "Re-seal"), pure: [`verdict`] reads facts the caller loaded and returns what to do with the
//! copy now. The checks run in this order, the cheapest and most local first, and nothing is
//! sealed before every one of them passes:
//!
//! 1. the wait before a re-seal has not passed: [`ResealVerdict::NotDue`] (only the awaiting
//!    record is read);
//! 2. the contact is gone, or the device id has no active holder: [`ResealVerdict::Drop`] (a
//!    copy never goes to a new holder of the id);
//! 3. the history row of the text is gone: [`ResealVerdict::Drop`] with `HistoryGone`;
//! 4. the first round only: the message is past its age limit: [`ResealVerdict::Expire`], before
//!    the send gate and before any node is asked, so a gate that never opens cannot stall it;
//! 5. the send gate is closed: [`ResealVerdict::WaitForGate`], the copy stays and is looked at at
//!    the next drain, step 4 ends it later.
//!
//! A copy of the re-sealed round has no later move than its failure: after step 3 it is
//! [`ResealVerdict::GiveUp`]. What follows a [`ResealVerdict::Reseal`] needs the store or a node
//! and stays with the caller in the `sdk`: the list fetch of the first send after an open (a
//! revoked key drops the copy), the queued caps (a full queue ends the copy as failed), the route
//! and the seal; any of them that fails rolls the seal back and leaves the awaiting record.
//! Every `match` here lists its variants (`wildcard_enum_match_arm` is denied on each).

use super::{
    settings::OutboxSettings,
    state::{DropReason, Round},
};

/// What the stored contact says about the device of the copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holder {
    /// The account of the copy is no contact any more.
    ContactGone,
    /// The device id has no active holder in the list of the contact, or another key holds it
    /// than the one whose address the copy was sent to.
    NotActive,
    /// The key the copy was sent to is the active holder of the device id.
    Active,
}

/// Whether the history row that holds the text of the copy is there.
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
    /// When a node took the copy, in unix seconds.
    pub sent_at: u64,
    /// The injected time now, in unix seconds.
    pub now: u64,
    /// What the stored contact says about the device.
    pub holder: Holder,
    /// The history row of the text.
    pub history: HistoryRow,
    /// The send gate of the contact.
    pub gate: Gate,
}

/// What to do with a copy awaiting its acknowledgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResealVerdict {
    /// The wait has not passed: nothing to do yet.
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
    if !settings.is_reseal_due(facts.sent_at, facts.now) {
        return ResealVerdict::NotDue;
    }
    match facts.holder {
        Holder::ContactGone => return ResealVerdict::Drop(DropReason::ContactGone),
        Holder::NotActive => return ResealVerdict::Drop(DropReason::DeviceNotActive),
        Holder::Active => {}
    }
    let written_at = match facts.history {
        HistoryRow::Gone => return ResealVerdict::Drop(DropReason::HistoryGone),
        HistoryRow::Written { written_at } => written_at,
    };
    match facts.round {
        Round::Reseal => ResealVerdict::GiveUp,
        Round::First => {
            if settings.is_expired(written_at, facts.now) {
                return ResealVerdict::Expire;
            }
            match facts.gate {
                Gate::Closed => ResealVerdict::WaitForGate,
                Gate::Open => ResealVerdict::Reseal,
            }
        }
    }
}

#[cfg(test)]
mod tests;
