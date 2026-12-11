// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of the set of seen message ids (ADR 0021 section 2.6.2, "Seen message ids
//! (receiver)"), as pure values: the caps and the lifetime of an entry, which entry a full set
//! gives up, when an entry has expired, what a duplicate costs and, in [`watermark`], which copy
//! of an id that left the set is refused. The records and their transactions live in
//! `pigeon-store`; the clock is injected by the caller.
//!
//! The set is a cache of what this device showed: a cap never refuses a payload. An entry that
//! left the set raises the eviction watermark of its sender or the floor, and a later copy of its
//! id is refused by that mark. The constants are derived values, not settings.

use std::time::Duration;

pub mod watermark;

pub use self::watermark::SenderTimeRefusal;

/// The most entries (shown and owed) one sender account holds.
///
/// A copy is dropped as a duplicate only while its id is still in the set, and a re-seal comes at
/// most [`crate::outbox::settings::LONGEST_RESEAL_WAIT`] after the first copy: 4 096 ids of one
/// account in that time is 585 a day at the widest wait. It equals the default of awaiting copies
/// per account and one sixteenth of [`TOTAL_CAP`].
pub const PER_SENDER_CAP: usize = 4_096;

/// The most entries in the whole set: 2^16, which is more than the rows the chat history holds at
/// its profile bound, so a full history keeps every id it shows.
pub const TOTAL_CAP: usize = 65_536;

/// How long an entry lives after it was first seen: 90 days, the sum of the longest wait of a
/// re-seal, the longest age of a queued copy and the longest wait of an intro blob, with room
/// (see the pin test).
pub const EXPIRY: Duration = Duration::from_hours(90 * 24);

/// The time between two sweeps of the expired entries while a profile is open.
pub const SWEEP_PERIOD: Duration = Duration::from_hours(24);

/// The most entries one transaction of a sweep deletes.
pub const SWEEP_CHUNK: usize = 100;

/// The two forms an entry has in the set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the two forms of an entry: shown and acknowledged, or shown and owed an acknowledgement"
)]
pub enum SeenForm {
    /// Shown, and nothing is owed to the sender for it.
    Shown,
    /// Shown, and an acknowledgement of it is still owed to the sender.
    Owed,
}

/// What a received copy of an id the set already holds is answered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a duplicate is dropped, with or without one more acknowledgement"
)]
pub enum DuplicateAction {
    /// Drop it and send nothing.
    Drop,
    /// Drop it and acknowledge the copy once: the sender sealed it again because no
    /// acknowledgement reached it.
    ReAcknowledge,
}

/// What a duplicate of an entry in `form` from a sender that is (`accepted`) or is not an accepted
/// correspondent is answered with. An owed entry is settled by its own triggers and a stranger is
/// never written to, so only a shown entry of an accepted correspondent is acknowledged again.
#[must_use]
pub fn duplicate_action(form: SeenForm, accepted: bool) -> DuplicateAction {
    if form == SeenForm::Shown && accepted {
        DuplicateAction::ReAcknowledge
    } else {
        DuplicateAction::Drop
    }
}

/// Whether an entry first seen at `first_seen` has expired at `now`, both in unix seconds: its
/// lifetime is over at first-seen plus [`EXPIRY`]. An entry first seen in the future never has;
/// only a cap removes it.
#[must_use]
pub fn is_expired(first_seen: u64, now: u64) -> bool {
    first_seen
        .checked_add(EXPIRY.as_secs())
        .is_some_and(|expires| expires <= now)
}

/// What one account holds in the set, for the choice of the account that gives an entry up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Holding<A> {
    /// The account.
    pub account: A,
    /// How many entries it holds.
    pub count: usize,
}

/// The account that gives an entry up when the set is at [`TOTAL_CAP`]: the one that holds the
/// most, and of those the lowest account, so the choice reads no entry of the set. No account
/// loses an entry to one that holds fewer. `None` for an empty set.
#[must_use]
pub fn fair_share_victim<A: Ord + Copy>(holdings: &[Holding<A>]) -> Option<A> {
    holdings
        .iter()
        .min_by(|first, second| {
            second
                .count
                .cmp(&first.count)
                .then(first.account.cmp(&second.account))
        })
        .map(|holding| holding.account)
}

/// One entry of an account, for the choice of the one it gives up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate<N> {
    /// The form of the entry.
    pub form: SeenForm,
    /// The unix seconds the entry was first seen at.
    pub first_seen: u64,
    /// The name of the entry, the last tie-break.
    pub name: N,
}

/// The entry an account gives up first: its oldest shown entry (by first-seen, then name), and
/// when it holds none, its oldest owed one. An owed entry is the last to go because only it can
/// still send an acknowledgement. Returns the index into `entries`; `None` for no entry.
#[must_use]
pub fn eviction_pick<N: Ord>(entries: &[Candidate<N>]) -> Option<usize> {
    entries
        .iter()
        .enumerate()
        .min_by(|(_, first), (_, second)| {
            first
                .form
                .cmp(&second.form)
                .then(first.first_seen.cmp(&second.first_seen))
                .then(first.name.cmp(&second.name))
        })
        .map(|(index, _)| index)
}

#[cfg(test)]
mod tests;
