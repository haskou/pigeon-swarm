// SPDX-License-Identifier: AGPL-3.0-only
//! When a message of a held contact waits at the node for the list of that contact, and when it no
//! longer does (ADR 0002 section 2.10, R7 receive side).
//!
//! A fetch that no node answered leaves the message unopened: it is **held**, and the fetch is
//! made again after a wait. `ListHolds::step` is the one decision, a pure function of what the
//! fetches of this open came to. The hold ends for good once it is as old as the setting, counted
//! from the first failed fetch of the account, or from the first failed fetch after which no node
//! answered for anybody, so many accounts wait no longer than one. A clock that went back ends it
//! too: no wait is ever without an end. In memory only, empty at every open.

use std::collections::HashMap;

use pigeon_crypto::account::AccountId;

/// What the receiver does with a message whose sender no list of this open confirms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListStep {
    /// Fetch the list of the account now, then decide again.
    Fetch,
    /// Leave the message at the node, unopened.
    Hold {
        /// The milliseconds until this answer can change by time alone: 0 when only a new round is
        /// needed.
        wait_ms: u64,
    },
    /// Open the message now, with no sender if no list confirms one by then.
    Open,
}

/// What the receive-side fetches of the list of one account came to in this open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// A node answered, whatever it said: nothing is asked again.
    Answered,
    /// No node answered the last fetch.
    Failing(Failing),
}

/// The fetches of one account that no node answered. Times are unix milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Failing {
    /// When the first of them was made.
    since: u64,
    /// When the last of them was made.
    tried_at: u64,
    /// How long after the last one the next one is due.
    wait_ms: u64,
}

/// The holds of one open of the profile (see the module documentation). It names contacts of the
/// profile, so it has no `Debug`.
#[derive(Default)]
pub(super) struct ListHolds {
    accounts: HashMap<AccountId, Standing>,
    /// When the first fetch was made after which no node answered any fetch.
    failing_since: Option<u64>,
    /// Whether a receive-side fetch of a contact's list has no answer in this round of the
    /// receiver: the round makes no other fetch of that kind, whatever list arrives on another
    /// path. The fetches of other work of the round (the first seal of an acknowledgement, a held
    /// grant, the answer to an intro) are not counted here.
    unanswered: bool,
}

impl ListHolds {
    /// What to do at `now_ms` with a message of `account` that no list of this open confirms, when
    /// a hold lasts `hold_ms`.
    pub(super) fn step(&self, account: &AccountId, now_ms: u64, hold_ms: u64) -> ListStep {
        let failing = match self.accounts.get(account) {
            Some(Standing::Answered) => return ListStep::Open,
            Some(Standing::Failing(failing)) => Some(failing),
            None => None,
        };
        let until_next_try =
            failing.and_then(|failing| left(failing.tried_at, failing.wait_ms, now_ms));
        if !self.unanswered && until_next_try.is_none() {
            return ListStep::Fetch;
        }
        let starts = [failing.map(|failing| failing.since), self.failing_since];
        let until_the_end = starts
            .into_iter()
            .flatten()
            .map(|since| left(since, hold_ms, now_ms))
            .min();
        match until_the_end {
            // No hold has started, so none is over: the next round makes the first fetch.
            None => ListStep::Hold { wait_ms: 0 },
            Some(None) => ListStep::Open,
            Some(Some(end)) => ListStep::Hold {
                wait_ms: until_next_try.unwrap_or(0).min(end),
            },
        }
    }

    /// A round of the receiver starts: it may make a fetch.
    pub(super) const fn start_round(&mut self) {
        self.unanswered = false;
    }

    /// A fetch for `account` starts at `now_ms`; the next one is due `wait_ms` later. Marked
    /// before the request, so a fetch that is cut counts as one that failed.
    pub(super) fn fetch_starts(&mut self, account: &AccountId, now_ms: u64, wait_ms: u64) {
        let since = match self.accounts.get(account) {
            Some(Standing::Failing(failing)) => failing.since,
            Some(Standing::Answered) | None => now_ms,
        };
        self.accounts.insert(
            *account,
            Standing::Failing(Failing {
                since,
                tried_at: now_ms,
                wait_ms,
            }),
        );
        self.failing_since.get_or_insert(now_ms);
        self.unanswered = true;
    }

    /// A node answered the fetch for `account`, with a list or with a refusal.
    pub(super) fn answered(&mut self, account: &AccountId) {
        self.accounts.insert(*account, Standing::Answered);
        self.failing_since = None;
        self.unanswered = false;
    }

    /// A list of an account that `is_listed` names was fetched on another path: its hold is over,
    /// and a device that this list did not confirm may have the list fetched for it.
    pub(super) fn list_arrived(&mut self, is_listed: impl Fn(&AccountId) -> bool) {
        self.accounts
            .retain(|account, standing| *standing == Standing::Answered || !is_listed(account));
        self.failing_since = None;
    }

    /// Forgets what is known of `account`.
    pub(super) fn forget(&mut self, account: &AccountId) {
        self.accounts.remove(account);
    }
}

/// The milliseconds that are left at `now_ms` of a wait of `span_ms` that started at `since_ms`:
/// `None` when it is over, which it also is on a clock that shows a time before its start.
fn left(since_ms: u64, span_ms: u64, now_ms: u64) -> Option<u64> {
    let elapsed = now_ms.checked_sub(since_ms)?;
    span_ms.checked_sub(elapsed).filter(|left| *left > 0)
}

#[cfg(test)]
mod tests;
