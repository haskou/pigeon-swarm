// SPDX-License-Identifier: AGPL-3.0-only
//! What a fan-out of the own mailbox grant leaves for the next one of the same open of the profile
//! (ADR 0021 section 2.15): which accounts had their turn, which nodes are not asked again before
//! the wait is over, and that wait. All of it belongs to one grant ([`Told`]): what is known about
//! another grant says nothing of this one.
//!
//! A **pass** gives each account with a record one turn. It can take several runs, because a run
//! ends at a node that does not answer.

use std::collections::{BTreeMap, BTreeSet};

use pigeon_crypto::{account::ACCOUNT_ID_LEN, write_grant::GrantNode};

use crate::registration::retry::RetryWait;

/// The account of a fan-out record.
type AccountBytes = [u8; ACCOUNT_ID_LEN];

/// A node that took nothing for this many accounts one after another, and refused a device of each,
/// is asked nothing more before the wait is over: every refused blob costs one of its few tickets.
const REFUSED_ACCOUNTS_BEFORE_A_REST: usize = 3;

/// What a grant of the own mailbox says: its registration version and the node it names.
#[derive(Clone, PartialEq, Eq)]
pub(in crate::messenger) struct Told {
    pub(in crate::messenger) version: u64,
    pub(in crate::messenger) node: GrantNode,
}

/// The nodes that took and that refused a message for one account.
#[derive(Default)]
pub(in crate::messenger) struct NodeAnswers {
    pub(in crate::messenger) took: BTreeSet<String>,
    pub(in crate::messenger) refused: BTreeSet<String>,
}

/// How far the fan-out of one network came.
#[derive(Default)]
pub(in crate::messenger) struct FanOutProgress {
    grant: Option<Told>,
    /// Whether the pass goes on with the next run.
    pass_is_open: bool,
    /// The accounts that had their turn in this pass.
    turns: BTreeSet<AccountBytes>,
    /// The accounts that had a turn in an earlier pass.
    earlier_turns: BTreeSet<AccountBytes>,
    /// The first account of the pass; the others follow in stored order and go round.
    first: Option<AccountBytes>,
    /// The account at which a silent node ended the last run: it goes on with its other nodes.
    stopped: Option<AccountBytes>,
    /// The nodes that did not answer.
    silent: BTreeSet<String>,
    /// The accounts in a row that each node refused.
    refusals: BTreeMap<String, Vec<AccountBytes>>,
    /// The key hashes of the other devices in the own list a node served last.
    pub(in crate::messenger) siblings: Vec<[u8; 32]>,
}

impl FanOutProgress {
    /// Starts a run that tells of `grant`: it goes on with an open pass, else it starts a new one.
    /// While the network `waits`, the silent and the resting nodes stay as they are.
    pub(in crate::messenger) fn begin(&mut self, grant: &Told, waits: bool) {
        if self.grant.as_ref() != Some(grant) {
            *self = Self {
                grant: Some(grant.clone()),
                ..Self::default()
            };
        }
        if self.pass_is_open {
            return;
        }
        self.pass_is_open = true;
        self.earlier_turns.append(&mut self.turns);
        if !waits {
            self.silent.clear();
            self.refusals.clear();
        }
    }

    /// The accounts of `listed`, in ascending order, that this run gives a turn, in the order of
    /// the pass.
    pub(in crate::messenger) fn due(&self, mut listed: Vec<AccountBytes>) -> Vec<AccountBytes> {
        if let Some(first) = self.first {
            let before = listed.partition_point(|account| *account < first);
            listed.rotate_left(before);
        }
        listed.retain(|account| !self.turns.contains(account) || self.stopped == Some(*account));
        listed
    }

    /// Gives `account` its turn, before anything is asked for it, so that whatever ends its step
    /// does not hold the others. Whether the turn goes on after a silent node.
    pub(in crate::messenger) fn take_turn(&mut self, account: AccountBytes) -> bool {
        self.turns.insert(account);
        self.stopped
            .take_if(|stopped| *stopped == account)
            .is_some()
    }

    /// `account` had no turn after all: no node that could take its message was asked.
    pub(in crate::messenger) fn give_turn_back(&mut self, account: &AccountBytes) {
        self.turns.remove(account);
    }

    /// The node that had to answer for `account` did not, so the run ends there.
    pub(in crate::messenger) fn stop_at(&mut self, account: AccountBytes) {
        self.stopped = Some(account);
    }

    /// Ends the pass; the next one starts with the first account of `left`, in the order of this
    /// one, that had no turn.
    pub(in crate::messenger) fn end_pass(&mut self, left: Vec<AccountBytes>) {
        self.stopped = None;
        if let Some(first) = self.due(left).first() {
            self.first = Some(*first);
        }
        self.pass_is_open = false;
    }

    /// Whether each account of `left` had a turn since the grant is told of.
    pub(in crate::messenger) fn all_had_a_turn(&self, left: &[AccountBytes]) -> bool {
        left.iter()
            .all(|account| self.turns.contains(account) || self.earlier_turns.contains(account))
    }

    /// The nodes of `addresses` that may be asked now: not silent and not resting.
    pub(in crate::messenger) fn answering(&self, addresses: &[String]) -> Vec<String> {
        let rests = |address: &String| {
            let refused = self.refusals.get(address);
            refused.is_some_and(|accounts| accounts.len() >= REFUSED_ACCOUNTS_BEFORE_A_REST)
        };
        let mut addresses = addresses.to_vec();
        addresses.retain(|address| !self.silent.contains(address) && !rests(address));
        addresses
    }

    /// Records that the node at `address` did not answer.
    pub(in crate::messenger) fn note_silence(&mut self, address: &str) {
        self.silent.insert(address.to_owned());
    }

    /// Records what the nodes did with the messages for `account`: a node that took one starts at
    /// zero again. The same account never counts twice in a row.
    pub(in crate::messenger) fn note_answers(
        &mut self,
        account: AccountBytes,
        answers: &NodeAnswers,
    ) {
        for address in &answers.took {
            self.refusals.remove(address);
        }
        for address in answers.refused.difference(&answers.took) {
            let accounts = self.refusals.entry(address.clone()).or_default();
            if accounts.last() != Some(&account) {
                accounts.push(account);
            }
        }
    }
}

/// How a fan-out ended, for the wait of its network.
#[derive(Clone, Copy)]
pub(in crate::messenger) struct FanOutEnd {
    /// A silent node ended it: the next tick goes on.
    pub(in crate::messenger) stopped: bool,
    /// Somebody is still to be told.
    pub(in crate::messenger) left: bool,
    /// Somebody who is still to be told had no turn yet with this grant.
    pub(in crate::messenger) no_turn_yet: bool,
}

/// The wait of the fan-out of one network after a run that left somebody.
pub(super) struct FanOutWait {
    grant: Told,
    /// `None` while the first pass is stopped at a silent node.
    wait: Option<RetryWait>,
    end: FanOutEnd,
}

impl FanOutWait {
    /// What is remembered after the fan-out of `grant` ended as `end` at `now`, with `earlier` from
    /// the run before: `None` when nobody is left to tell.
    pub(super) fn after(
        earlier: Option<Self>,
        grant: &Told,
        end: FanOutEnd,
        now: std::time::SystemTime,
    ) -> Option<Self> {
        if !end.left {
            return None;
        }
        let earlier = earlier
            .filter(|earlier| earlier.grant == *grant)
            .and_then(|earlier| earlier.wait);
        let wait = if end.stopped {
            earlier
        } else {
            Some(RetryWait::after_failure(earlier, now))
        };
        Some(Self {
            grant: grant.clone(),
            wait,
            end,
        })
    }

    /// Whether the next run that tells of `grant` is not due at `now`. Another grant never waits.
    pub(super) fn holds_back(&mut self, grant: &Told, now: std::time::SystemTime) -> bool {
        self.grant == *grant && self.wait.as_mut().is_some_and(|wait| !wait.is_over(now))
    }

    /// The failed attempts to show, or `None` once everybody had a turn. A pass that a silent node
    /// stopped counts as one.
    pub(super) fn shown_attempts(&self) -> Option<u32> {
        let ended = self.wait.as_ref().map_or(0, RetryWait::failed_attempts);
        self.end
            .no_turn_yet
            .then(|| ended.saturating_add(u32::from(self.end.stopped)))
    }
}

#[cfg(test)]
mod tests;
