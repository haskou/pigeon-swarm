// SPDX-License-Identifier: AGPL-3.0-only
//! The nodes under the unlock card: each node the settings file named at the
//! start of the program, and how it answered its one check.
//!
//! The list is held by the root of the window, not by the unlock screen, so it
//! lives through every draw of it: [`NodeList::begin`] gives the rows to check
//! once. It is the file of the start, so it ends ([`NodeList::end`]) once a
//! password was accepted, a node was saved or an account is being made
//! ([`FirstRun::ends_the_saved_nodes`](super::FirstRun::ends_the_saved_nodes)):
//! a later gate would show an old id, or miss the node that was saved.
//!
//! No row says which node the account uses: before the unlock nobody can know
//! it. The list is display only. It holds no event of the flow and changes no
//! node: what differs is decided in the settings, after the unlock.

use crate::model::settings::MAX_NODE_ADDRESSES;
use crate::port::first_run::SavedNode;
use crate::port::saved_nodes::NodeAnswer;

/// Where the check of a node stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// The node was not heard of yet.
    Checking,
    /// The check ended.
    Answered(NodeAnswer),
}

/// One node of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeRow {
    /// The node as the settings file names it.
    pub node: SavedNode,
    /// How it answered.
    pub check: Check,
}

/// What the panel says under its rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListNote {
    /// At least one node answered with another id.
    AnotherId,
    /// Every node was checked and none answered.
    AllDown,
}

/// The nodes of the settings file with their checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeList {
    rows: Vec<NodeRow>,
    begun: bool,
}

impl NodeList {
    /// The list of `nodes`, in the order of the settings file, none checked.
    /// The file holds at most [`MAX_NODE_ADDRESSES`]; no more are taken.
    #[must_use]
    pub fn of(nodes: Vec<SavedNode>) -> Self {
        let rows = nodes
            .into_iter()
            .take(MAX_NODE_ADDRESSES)
            .map(|node| NodeRow {
                node,
                check: Check::Checking,
            })
            .collect();
        Self { rows, begun: false }
    }

    /// The rows, in the order of the settings file.
    #[must_use]
    pub fn rows(&self) -> &[NodeRow] {
        &self.rows
    }

    /// The places to check: every row at the first call, none at any later
    /// one.
    #[must_use]
    pub fn begin(&mut self) -> Vec<usize> {
        if self.begun {
            return Vec::new();
        }
        self.begun = true;
        (0..self.rows.len()).collect()
    }

    /// The list is over: it is empty from now on, whatever answers later, and
    /// has nothing to check.
    pub fn end(&mut self) {
        self.rows.clear();
    }

    /// The node at `place` answered. Only its own row changes, and only while
    /// it still waits for its answer.
    pub fn answered(&mut self, place: usize, answer: NodeAnswer) {
        if let Some(row) = self.rows.get_mut(place)
            && row.check == Check::Checking
        {
            row.check = Check::Answered(answer);
        }
    }

    /// `true` while a node still waits for its answer.
    #[must_use]
    pub fn checking(&self) -> bool {
        self.rows.iter().any(|row| row.check == Check::Checking)
    }

    /// The note of the panel, over all rows: it names no node.
    #[must_use]
    pub fn note(&self) -> Option<ListNote> {
        let answered = |answer| move |row: &NodeRow| row.check == Check::Answered(answer);
        if self.rows.iter().any(answered(NodeAnswer::WrongId)) {
            return Some(ListNote::AnotherId);
        }
        let all_down = !self.rows.is_empty() && self.rows.iter().all(answered(NodeAnswer::Down));
        all_down.then_some(ListNote::AllDown)
    }
}

#[cfg(test)]
mod tests;
