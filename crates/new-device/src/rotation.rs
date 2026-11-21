// SPDX-License-Identifier: AGPL-3.0-only
//! Which node serves the next `DeviceList` fetch of the wait (ADR 0025 section
//! 2.8.5, R3: "every 10 seconds from a different node each time").
//!
//! A pure round robin over the configured nodes: a fetch that succeeded at one
//! node is followed by one at the next, so two fetches in a row never use the
//! same node while there are two or more. A node that cannot be reached is
//! skipped for this cycle only.

/// The order of the directory nodes of the wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeRotation {
    nodes: Vec<String>,
    /// The index the next cycle tries first.
    cursor: usize,
}

impl NodeRotation {
    /// A rotation over `nodes`, in order, without repeats.
    #[must_use]
    pub fn new(nodes: &[String]) -> Self {
        let mut unique: Vec<String> = Vec::with_capacity(nodes.len());
        for node in nodes {
            if !unique.contains(node) {
                unique.push(node.clone());
            }
        }
        Self {
            nodes: unique,
            cursor: 0,
        }
    }

    /// The indexes to try for the next fetch, in order: the cursor first, then
    /// the others, so an unreachable node is followed by the next one.
    #[must_use]
    pub fn cycle(&self) -> Vec<usize> {
        let (count, start) = (self.nodes.len(), self.cursor);
        (0..count).map(|offset| (start + offset) % count).collect()
    }

    /// The address at `index` of [`NodeRotation::cycle`].
    #[must_use]
    pub fn address(&self, index: usize) -> Option<&str> {
        self.nodes.get(index).map(String::as_str)
    }

    /// Records that the fetch at `index` was answered: the next cycle starts
    /// after it.
    pub fn answered_by(&mut self, index: usize) {
        if !self.nodes.is_empty() {
            self.cursor = (index + 1) % self.nodes.len();
        }
    }
}

#[cfg(test)]
mod tests;
