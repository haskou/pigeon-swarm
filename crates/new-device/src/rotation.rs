// SPDX-License-Identifier: AGPL-3.0-only
//! The directory nodes one fetch of the wait asks (ADR 0025 sections 2.8.5 and
//! 9.10): every distinct node once, in the order of the configuration.

/// The directory nodes of the wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeRotation {
    nodes: Vec<String>,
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
        Self { nodes: unique }
    }

    /// The distinct addresses in the order of the configuration: the nodes one
    /// pass over the rotation asks, each once.
    #[must_use]
    pub fn addresses(&self) -> &[String] {
        &self.nodes
    }
}

#[cfg(test)]
mod tests;
