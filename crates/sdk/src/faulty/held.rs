// SPDX-License-Identifier: AGPL-3.0-only
//! The connections that the program under test holds: every dial that succeeds gets a number, and
//! the end is noted when the program drops the connection. A plan answers how many are held now
//! and how many were held at once since a mark.
//!
//! What is counted is the connection object of the program and not its socket: a node sees a
//! connection for a moment longer than the program holds it, so sockets give no exact number.

use std::sync::Arc;

use super::{Connection, FaultPlan};

/// One connection that the program opened through a wrapped connector.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Held {
    /// Its number, counted from 0 over the life of the plan; [`super::Call::connection`] names it.
    pub number: usize,
    /// What it was opened for.
    pub kind: Connection,
    /// The node address it was opened to.
    pub address: String,
}

/// A moment in the life of a plan ([`FaultPlan::mark`]).
#[derive(Clone, Copy, Debug)]
pub struct Mark(usize);

/// A connection that began or ended.
enum Change {
    Opened(Held),
    Ended(usize),
}

impl Change {
    fn apply<'log>(&'log self, held: &mut Vec<&'log Held>) {
        match self {
            Self::Opened(new) => held.push(new),
            Self::Ended(number) => held.retain(|one| one.number != *number),
        }
    }
}

/// Every connection of a plan, as the changes in their order.
#[derive(Default)]
pub(super) struct Connections {
    changes: Vec<Change>,
    opened: usize,
}

impl Connections {
    fn open(&mut self, kind: Connection, address: &str) -> usize {
        let number = self.opened;
        self.opened += 1;
        self.changes.push(Change::Opened(Held {
            number,
            kind,
            address: address.to_owned(),
        }));
        number
    }

    /// The connections held after the first `since` changes, then after each later one.
    fn held_from(&self, since: usize) -> Vec<Vec<&Held>> {
        let (before, after) = self.changes.split_at(since.min(self.changes.len()));
        let mut now = Vec::new();
        for change in before {
            change.apply(&mut now);
        }
        let mut moments = vec![now.clone()];
        for change in after {
            change.apply(&mut now);
            moments.push(now.clone());
        }
        moments
    }
}

/// Notes the end of its connection when the last wrapper of the connection is dropped. The wrapper
/// can be cloned, so it keeps this behind an [`Arc`] and a clone is no second connection.
pub(super) struct Open {
    plan: FaultPlan,
    pub(super) number: usize,
    /// The node address it was opened to.
    pub(super) address: String,
}

impl Drop for Open {
    fn drop(&mut self) {
        let ended = Change::Ended(self.number);
        self.plan.state().connections.changes.push(ended);
    }
}

impl FaultPlan {
    /// Notes a connection that the program holds from now on, until the last clone of the answer
    /// is dropped.
    pub(super) fn opened(&self, kind: Connection, address: &str) -> Arc<Open> {
        let number = self.state().connections.open(kind, address);
        Arc::new(Open {
            plan: self.clone(),
            number,
            address: address.to_owned(),
        })
    }

    /// This moment, for [`FaultPlan::most_held`] and [`FaultPlan::opened_since`].
    #[must_use]
    pub fn mark(&self) -> Mark {
        Mark(self.state().connections.changes.len())
    }

    /// The connections to `address` that the program holds now, oldest first.
    #[must_use]
    pub fn held(&self, address: &str) -> Vec<Held> {
        let state = self.state();
        let last = state.connections.held_from(usize::MAX).pop();
        last.unwrap_or_default()
            .into_iter()
            .filter(|held| held.address == address)
            .cloned()
            .collect()
    }

    /// The most connections to `address` that the program held at one time since `mark`, the ones
    /// held at the mark included; with a `kind`, only the ones opened for it.
    #[must_use]
    pub fn most_held(&self, mark: Mark, address: &str, kind: Option<Connection>) -> usize {
        let counts =
            |held: &&Held| held.address == address && kind.is_none_or(|only| held.kind == only);
        let state = self.state();
        let moments = state.connections.held_from(mark.0);
        moments
            .into_iter()
            .map(|held| held.into_iter().filter(counts).count())
            .max()
            .unwrap_or(0)
    }

    /// The connections opened since `mark`, held or ended, in the order of their dials.
    #[must_use]
    pub fn opened_since(&self, mark: Mark) -> Vec<Held> {
        let state = self.state();
        let changes = state.connections.changes.iter().skip(mark.0);
        changes
            .filter_map(|change| match change {
                Change::Opened(held) => Some(held.clone()),
                Change::Ended(_) => None,
            })
            .collect()
    }
}
