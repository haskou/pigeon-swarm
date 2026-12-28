// SPDX-License-Identifier: AGPL-3.0-only
//! The nodes the settings file names, and the one check of each that the
//! unlock screen shows.
//!
//! The port is apart from [`super::first_run::NodeBackend`]: that one reaches
//! and saves a node the person chose, this one only looks. Its answer is a
//! word to show. It carries no id and no address, so nothing that receives it
//! can pin, choose or accept a node.

use super::first_run::{PortFuture, SavedNode};

/// How a saved node answered its check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeAnswer {
    /// It answered with the id the settings file names. The file is plain text,
    /// so this says nothing of who wrote that id.
    Up,
    /// It was not reached, or it refused.
    Down,
    /// A node answered with another id than the saved one.
    WrongId,
}

/// The nodes of the settings file.
pub trait SavedNodes {
    /// The nodes the settings file named when the program started, in the
    /// order of the file. No node is asked.
    fn nodes(&self) -> Vec<SavedNode>;

    /// Asks the node at `place` of [`Self::nodes`] for the id its handshake
    /// gives, and compares it with the saved one. Checks run side by side and
    /// none waits for another call of the backend. Nothing is saved.
    fn check(&self, place: usize) -> PortFuture<NodeAnswer>;
}

#[cfg(test)]
pub(crate) mod doubles;
