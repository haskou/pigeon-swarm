// SPDX-License-Identifier: AGPL-3.0-only
//! The inbox comes first (ADR 0021 section 2.6.2): a copy a node took is sealed again, or ended
//! because nothing acknowledged it, only after the own mailbox of its network was read to empty:
//! every copy goes out and is read in the network of its send, so its acknowledgement arrives there
//! alone. The same holds for a copy that was sealed again and still waits to go out, before it is
//! sent and at its age limit ([`queued_age`]): a node took its first copy. This module is the one
//! place of that rule, pure: the caller reads the mailbox and passes in what the reads showed.
//!
//! The mailbox of the network that is drained is read at the moment of the verdict
//! ([`OwnMailboxes::looked`]) for the copies of that network. A copy of another network needs an
//! empty read of its own mailbox that began at or after the copy became due and is not older than
//! the longest delay. A read time later than now proves nothing, so a clock moved either way only
//! delays.

use std::collections::BTreeMap;

use super::{
    reseal::ResealVerdict,
    settings::OutboxSettings,
    state::{CopyKind, Round},
    timing::AckWait,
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
    /// The id of the drained network.
    pub drained: Vec<u8>,
    /// The read of the mailbox of the drained network, made for this drain; `None` when it was
    /// not answered or not made.
    pub looked: Option<MailboxRead>,
    /// For each network with an own mailbox, when the last empty read of that mailbox began (unix
    /// seconds); `None` for one with no empty read.
    pub recorded: BTreeMap<Vec<u8>, Option<u64>>,
}

impl OwnMailboxes {
    /// No mailbox was read for the drain of `network`: nothing is proven for its copies.
    #[must_use]
    pub fn unread(network: &[u8]) -> Self {
        Self {
            drained: network.to_vec(),
            looked: None,
            recorded: BTreeMap::new(),
        }
    }

    /// Whether `network` is the drained one: a copy of another network is not sent by this drain.
    #[must_use]
    pub fn drains(&self, network: &[u8]) -> bool {
        self.drained == network
    }
}

/// Whether a copy a node took, sent in `network`, which waits as `wait` says, keeps its state at
/// `now` although `verdict` would end it or seal it again: the own mailbox of `network` was not read
/// to empty since the copy became due. A verdict that does not rest on a missing acknowledgement is
/// never held back.
#[must_use]
#[deny(clippy::wildcard_enum_match_arm)]
pub fn waits_for_inbox(
    settings: &OutboxSettings,
    verdict: ResealVerdict,
    network: &[u8],
    wait: AckWait,
    now: u64,
    mailboxes: &OwnMailboxes,
) -> bool {
    match verdict {
        ResealVerdict::NotDue | ResealVerdict::Drop(_) | ResealVerdict::WaitForGate => false,
        ResealVerdict::Expire | ResealVerdict::GiveUp | ResealVerdict::Reseal => {
            !read_to_empty(settings, network, wait.due_at, now, mailboxes)
        }
    }
}

/// What the age limit and the reads of the own mailboxes let a queued copy do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueuedAge {
    /// The copy is under its age limit and may be sent.
    Within,
    /// The copy is past its age limit and ends as failed.
    Ends,
    /// The copy keeps its state and is not sent: a node took its first copy, whose acknowledgement
    /// may wait in the own mailbox of its network.
    WaitsForInbox,
}

/// What a queued copy of `kind` in `network` whose text dates from `enqueued_at` (unix seconds) may
/// do at `now`, with what is known of the own mailboxes. A copy of the re-sealed round needs the one
/// of `network` read to empty, to be sent as well as to end: below its age limit by a read that is
/// not older than the longest delay, at the limit by one that began since the limit. The new seal
/// itself needed such a read since its first copy was due, whenever that was, and a copy that waits
/// to go out needs a recent one again.
#[must_use]
#[deny(clippy::wildcard_enum_match_arm)]
pub fn queued_age(
    settings: &OutboxSettings,
    kind: CopyKind,
    network: &[u8],
    enqueued_at: u64,
    now: u64,
    mailboxes: &OwnMailboxes,
) -> QueuedAge {
    let (allowed, read_since) = if settings.is_expired(enqueued_at, now) {
        let limit = enqueued_at.saturating_add(settings.max_age().as_secs());
        (QueuedAge::Ends, limit)
    } else {
        (QueuedAge::Within, enqueued_at)
    };
    match kind {
        CopyKind::Control | CopyKind::Message(Round::First) => allowed,
        CopyKind::Message(Round::Reseal) => {
            if read_to_empty(settings, network, read_since, now, mailboxes) {
                allowed
            } else {
                QueuedAge::WaitsForInbox
            }
        }
    }
}

/// Whether the own mailbox of `network` was read to empty: the one of the drained network by the
/// read of this drain, any other one by a read that began at `since` or later. A network that is not
/// in the record proves nothing.
fn read_to_empty(
    settings: &OutboxSettings,
    network: &[u8],
    since: u64,
    now: u64,
    mailboxes: &OwnMailboxes,
) -> bool {
    if mailboxes.drains(network) {
        mailboxes.looked.is_some_and(MailboxRead::is_to_empty)
    } else {
        let began = mailboxes.recorded.get(network).copied().flatten();
        began.is_some_and(|began| proves(settings, began, since, now))
    }
}

/// Whether an empty read that began at `began` proves at `now` that nothing arrived before `since`
/// and still waits.
fn proves(settings: &OutboxSettings, began: u64, since: u64, now: u64) -> bool {
    since <= began
        && now
            .checked_sub(began)
            .is_some_and(|age| age <= settings.max_delay().as_secs())
}

#[cfg(test)]
mod tests;
