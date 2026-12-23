// SPDX-License-Identifier: AGPL-3.0-only
//! The inbox comes first (ADR 0021 section 2.6.2): a copy a node took is sealed again, or ended
//! because nothing acknowledged it, only after every own mailbox was read to empty, for its
//! acknowledgement may wait there. The same holds for the age limit of a copy that was sealed again
//! and still waits to go out ([`queued_age`]): a node took its first copy. This module is the one
//! place of that rule, pure: the caller reads the mailbox and passes in what the reads showed.
//!
//! The mailbox of the network that is drained is read at the moment of the verdict
//! ([`OwnMailboxes::looked`]). Every other own mailbox needs an empty read that began at or after
//! the copy became due and is not older than the longest delay: the record of a copy names no
//! network, so its acknowledgement may wait in any of them. A read time later than now proves
//! nothing, so a clock moved either way only delays.

use super::{
    reseal::ResealVerdict,
    settings::OutboxSettings,
    state::{CopyKind, Round},
};

/// What one answered read of an own mailbox showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MailboxRead {
    /// The node may have left blobs out of the answer.
    pub full: bool,
    /// Every blob of the answer was opened or refused for good by the reader; true for an answer
    /// with no blob.
    pub all_handled: bool,
}

impl MailboxRead {
    /// Whether the mailbox was read to empty: nothing in it waits for the reader.
    #[must_use]
    pub const fn is_to_empty(self) -> bool {
        !self.full && self.all_handled
    }
}

/// What is known of the own mailboxes of a profile when a drain asks for the verdicts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnMailboxes {
    /// The read of the mailbox of the drained network, made for this drain; `None` when it was
    /// not answered or not made.
    pub looked: Option<MailboxRead>,
    /// For each other own mailbox, when its last empty read began (unix seconds); `None` for one
    /// with no empty read.
    pub others: Vec<Option<u64>>,
}

impl OwnMailboxes {
    /// No mailbox was read: nothing is proven.
    #[must_use]
    pub const fn unread() -> Self {
        Self {
            looked: None,
            others: Vec::new(),
        }
    }
}

/// Whether a copy a node took at `sent_at` (unix seconds) keeps its state at `now` although
/// `verdict` would end it or seal it again: some own mailbox was not read to empty since the copy
/// became due. A verdict that does not rest on a missing acknowledgement is never held back.
#[must_use]
#[deny(clippy::wildcard_enum_match_arm)]
pub fn waits_for_inbox(
    settings: &OutboxSettings,
    verdict: ResealVerdict,
    sent_at: u64,
    now: u64,
    mailboxes: &OwnMailboxes,
) -> bool {
    match verdict {
        ResealVerdict::NotDue | ResealVerdict::Drop(_) | ResealVerdict::WaitForGate => false,
        ResealVerdict::Expire | ResealVerdict::GiveUp | ResealVerdict::Reseal => {
            let due_at = sent_at.saturating_add(settings.reseal_wait().as_secs());
            !read_to_empty(settings, due_at, now, mailboxes)
        }
    }
}

/// What the age limit does to a queued copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueuedAge {
    /// The copy is under its age limit and may be sent.
    Within,
    /// The copy is past its age limit and ends as failed.
    Ends,
    /// The copy is past its age limit and is not sent any more, but it keeps its state: a node took
    /// its first copy, whose acknowledgement may wait in an own mailbox.
    WaitsForInbox,
}

/// What the age limit does at `now` to a queued copy of `kind` whose text dates from
/// `enqueued_at` (unix seconds), with what is known of the own mailboxes.
#[must_use]
#[deny(clippy::wildcard_enum_match_arm)]
pub fn queued_age(
    settings: &OutboxSettings,
    kind: CopyKind,
    enqueued_at: u64,
    now: u64,
    mailboxes: &OwnMailboxes,
) -> QueuedAge {
    if !settings.is_expired(enqueued_at, now) {
        return QueuedAge::Within;
    }
    match kind {
        CopyKind::Control | CopyKind::Message(Round::First) => QueuedAge::Ends,
        CopyKind::Message(Round::Reseal) => {
            let due_at = enqueued_at.saturating_add(settings.max_age().as_secs());
            if read_to_empty(settings, due_at, now, mailboxes) {
                QueuedAge::Ends
            } else {
                QueuedAge::WaitsForInbox
            }
        }
    }
}

/// Whether every own mailbox was read to empty for a copy due since `due_at`.
fn read_to_empty(
    settings: &OutboxSettings,
    due_at: u64,
    now: u64,
    mailboxes: &OwnMailboxes,
) -> bool {
    mailboxes.looked.is_some_and(MailboxRead::is_to_empty)
        && mailboxes
            .others
            .iter()
            .all(|began| began.is_some_and(|began| proves(settings, began, due_at, now)))
}

/// Whether an empty read that began at `began` proves at `now` that nothing waits for a copy due
/// since `due_at`.
fn proves(settings: &OutboxSettings, began: u64, due_at: u64, now: u64) -> bool {
    due_at <= began
        && now
            .checked_sub(began)
            .is_some_and(|age| age <= settings.max_delay().as_secs())
}

#[cfg(test)]
mod tests;
