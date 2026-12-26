// SPDX-License-Identifier: AGPL-3.0-only
//! When a message of a held contact waits at the node for the list of that contact, and when it no
//! longer does (ADR 0002 section 2.10, R7 receive side).
//!
//! A fetch that no node answered leaves the message unopened: it is **held**, and the fetch is
//! made again after a wait. `ListHolds::step` is the one decision, a pure function of what the
//! fetches of this open came to.
//!
//! - One fetch is **out** at a time, and while it is no message of any account is opened. A caller
//!   that stops waiting for it has learned nothing: the fetch is still out. It has failed only when
//!   its time is over or the node could not be asked.
//! - The wait for the next fetch counts from the failure and not from the start. A fetch can be out
//!   for longer than that wait, and the next one would be due at once, for ever.
//! - The hold ends for good once it is as old as the setting, counted from the start of the first
//!   failed fetch of the account, or of the first failed fetch after which no node answered for
//!   anybody, so many accounts wait no longer than one.
//! - A clock that went back ends it too, and a fetch that is out for [`FETCH_LIMIT`] holds nobody
//!   any more, whatever became of the caller that made it: no wait is ever without an end.
//!
//! In memory only, empty at every open.

use std::{collections::HashMap, time::Duration};

use pigeon_crypto::account::AccountId;

use crate::time::duration_ms;

/// The longest that a fetch of a list is out, its retries included: 120 s, the limit of any work
/// that a received message sets off (four requests of 30 s).
pub const FETCH_LIMIT: Duration = Duration::from_mins(2);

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
    /// When the last of them failed.
    failed_at: u64,
    /// How long after that the next one is due.
    wait_ms: u64,
}

/// The fetch that is out. Times are unix milliseconds.
struct Out {
    account: AccountId,
    asked_at: u64,
}

/// The holds of one open of the profile (see the module documentation). It names contacts of the
/// profile, so it has no `Debug`.
#[derive(Default)]
pub(super) struct ListHolds {
    accounts: HashMap<AccountId, Standing>,
    out: Option<Out>,
    /// When the first fetch was made after which no node answered any fetch.
    failing_since: Option<u64>,
    /// Whether a receive-side fetch of a contact's list failed in this round of the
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
        let until_the_fetch_ends = self
            .out
            .as_ref()
            .and_then(|out| left(out.asked_at, duration_ms(FETCH_LIMIT), now_ms));
        if let Some(wait_ms) = until_the_fetch_ends {
            return ListStep::Hold { wait_ms };
        }
        let until_next_try =
            failing.and_then(|failing| left(failing.failed_at, failing.wait_ms, now_ms));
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

    /// A fetch for `account` is asked for at `now_ms`, and is out from now on.
    pub(super) const fn fetch_starts(&mut self, account: &AccountId, now_ms: u64) {
        self.out = Some(Out {
            account: *account,
            asked_at: now_ms,
        });
    }

    /// Whether the fetch for `account` is out: only then its answer says anything about the
    /// account.
    pub(super) fn is_out(&self, account: &AccountId) -> bool {
        self.out.as_ref().is_some_and(|out| out.account == *account)
    }

    /// Nobody waits for the fetch for `account` any more, and nothing is known of its end: the next
    /// one is due at once.
    pub(super) fn fetch_dropped(&mut self, account: &AccountId) {
        self.out.take_if(|out| out.account == *account);
    }

    /// No node answered the fetch for `account`, which is known since `now_ms`; the next one is due
    /// `wait_ms` later. Nothing for a fetch that is not out.
    pub(super) fn fetch_failed(&mut self, account: &AccountId, now_ms: u64, wait_ms: u64) {
        let Some(out) = self.out.take_if(|out| out.account == *account) else {
            return;
        };
        let since = match self.accounts.get(account) {
            Some(Standing::Failing(failing)) => failing.since,
            Some(Standing::Answered) | None => out.asked_at,
        };
        self.accounts.insert(
            *account,
            Standing::Failing(Failing {
                since,
                failed_at: now_ms,
                wait_ms,
            }),
        );
        self.failing_since.get_or_insert(out.asked_at);
        self.unanswered = true;
    }

    /// A node answered the fetch for `account`, with a list or with a refusal.
    pub(super) fn answered(&mut self, account: &AccountId) {
        self.fetch_dropped(account);
        self.accounts.insert(*account, Standing::Answered);
        self.failing_since = None;
        self.unanswered = false;
    }

    /// A list of an account that `is_listed` names was fetched on another path: its hold is over, a
    /// fetch that is out for it is not needed, and a device that this list did not confirm may have
    /// the list fetched for it.
    pub(super) fn list_arrived(&mut self, is_listed: impl Fn(&AccountId) -> bool) {
        self.accounts
            .retain(|account, standing| *standing == Standing::Answered || !is_listed(account));
        self.out.take_if(|out| is_listed(&out.account));
        self.failing_since = None;
    }

    /// Forgets what is known of `account`, and the fetch that is out for it.
    pub(super) fn forget(&mut self, account: &AccountId) {
        self.fetch_dropped(account);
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
