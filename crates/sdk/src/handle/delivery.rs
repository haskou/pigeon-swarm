// SPDX-License-Identifier: AGPL-3.0-only
//! What an owner-thread answer carries when its value must not be lost if the caller leaves: a
//! message outcome, the id of a receiver that was just opened, or the id of an offer that was just
//! made (ADR 0028 section 2.9, "Caller cancels").
//!
//! The owner thread hands a message out ([`Handed`]) and keeps its blob unconfirmed. The caller's
//! side says [`Returned::Read`] when its future read the answer, or [`Returned::Unread`] with the
//! outcome when the future was dropped first; the owner then confirms after the read, or parks the
//! outcome again for the next call. A receiver id nobody read is closed ([`Returned::Unnamed`]) and
//! an offer id nobody read ends the offer ([`Returned::UnnamedOffer`]). The return path is
//! unbounded on purpose: it never refuses a value that carries a message, and it holds at most one
//! entry per answer the owner has given.

use super::{
    linking::{OfferId, OfferStarted},
    receivers::ReceiverId,
    wire::Slot,
};
use crate::{InboxOutcome, messenger::Handout};

/// The name of an outcome that was handed out: the receiver it was read from and its blob.
pub(super) struct Ticket {
    pub(super) receiver: ReceiverId,
    pub(super) handout: Handout,
}

/// The answer of a read: an outcome with its ticket, or nothing read.
pub(super) struct Handed {
    outcome: Option<InboxOutcome>,
    ticket: Option<Ticket>,
}

impl Handed {
    /// A read that found nothing.
    pub(super) const fn nothing() -> Self {
        Self {
            outcome: None,
            ticket: None,
        }
    }

    /// `outcome`, read from `receiver` and named by `handout`.
    pub(super) const fn of(outcome: InboxOutcome, receiver: ReceiverId, handout: Handout) -> Self {
        Self {
            outcome: Some(outcome),
            ticket: Some(Ticket { receiver, handout }),
        }
    }

    /// The outcome and its ticket.
    pub(super) fn into_parts(self) -> (Option<InboxOutcome>, Option<Ticket>) {
        (self.outcome, self.ticket)
    }
}

/// What the caller's side tells the owner about an answer it was given. No `Debug`: it may hold a
/// message.
pub(super) enum Returned {
    /// The caller read the outcome of the ticket.
    Read(Slot<Ticket>),
    /// The caller never read the outcome: the owner parks it again.
    Unread(Slot<Ticket>, Slot<InboxOutcome>),
    /// The caller never read the id of this receiver: nobody can name it, so it is closed.
    Unnamed(Slot<ReceiverId>),
    /// The caller never read the id of this offer: nobody can name it, so it ends.
    UnnamedOffer(Slot<OfferId>),
}

impl Handed {
    /// What an unread answer of this kind tells the owner.
    pub(super) fn returned(self) -> Option<Returned> {
        match self.into_parts() {
            (Some(outcome), Some(ticket)) => {
                Some(Returned::Unread(Slot::new(ticket), Slot::new(outcome)))
            }
            _ => None,
        }
    }
}

/// What an unread receiver id tells the owner.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the signature of `Back::undo`, which other answers fill with `None`"
)]
pub(super) fn unnamed(receiver: ReceiverId) -> Option<Returned> {
    Some(Returned::Unnamed(Slot::new(receiver)))
}

/// What an unread offer tells the owner.
#[expect(
    clippy::unnecessary_wraps,
    clippy::needless_pass_by_value,
    reason = "the signature of `Back::undo`, which other answers fill with `None`"
)]
pub(super) fn unnamed_offer(started: OfferStarted) -> Option<Returned> {
    Some(Returned::UnnamedOffer(Slot::new(started.offer())))
}
