// SPDX-License-Identifier: AGPL-3.0-only
//! Which reachable node takes which connection class (ADR 0021 section 2.13,
//! user decision 2026-10-24, Q3).
//!
//! A node that sees both the requests that prove possession of the device's own
//! mailbox keys (class U) and the requests that name an account or reach
//! another party (class N) from one address could link the mailbox to the
//! account behind it. So when at least two nodes of the network are reachable,
//! class U goes to one and class N to another; only when one node is reachable
//! does it take both, on two connections with two peer ids.
//!
//! This module only chooses addresses. Which nodes are reachable is the
//! caller's knowledge, and the connections themselves are opened by the
//! [`NodeConnector`](crate::port::NodeConnector).

use crate::error::SdkError;

/// The node address for each connection class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeRoles {
    own: String,
    named: String,
}

impl NodeRoles {
    /// Chooses the nodes for class U and class N from the reachable ones, in
    /// the caller's order of preference: the first address takes class U (the
    /// node that keeps the device's own mailbox), the first address that
    /// differs from it takes class N. A repeated address counts once. With one
    /// distinct address, that node takes both.
    ///
    /// # Errors
    /// [`SdkError::NoNodeAddress`] when `reachable` is empty.
    pub fn choose(reachable: &[String]) -> Result<Self, SdkError> {
        let own = reachable.first().ok_or(SdkError::NoNodeAddress)?;
        let named = reachable
            .iter()
            .find(|address| *address != own)
            .unwrap_or(own);
        Ok(Self {
            own: own.clone(),
            named: named.clone(),
        })
    }

    /// The node for class U: it keeps the device's own mailbox, registers it
    /// and serves its reads.
    #[must_use]
    pub fn own(&self) -> &str {
        &self.own
    }

    /// The node for class N: directory requests and other requests that name
    /// an account.
    #[must_use]
    pub fn named(&self) -> &str {
        &self.named
    }

    /// Whether the two classes go to different nodes.
    #[must_use]
    pub fn is_split(&self) -> bool {
        self.own != self.named
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addresses(list: &[&str]) -> Vec<String> {
        list.iter().map(|address| (*address).to_owned()).collect()
    }

    #[test]
    fn two_reachable_nodes_take_one_class_each() {
        let roles = NodeRoles::choose(&addresses(&["node-a", "node-b"])).unwrap();

        assert_eq!(roles.own(), "node-a");
        assert_eq!(roles.named(), "node-b");
        assert!(roles.is_split());
    }

    #[test]
    fn one_reachable_node_takes_both_classes() {
        let roles = NodeRoles::choose(&addresses(&["node-a"])).unwrap();

        assert_eq!(roles.own(), "node-a");
        assert_eq!(roles.named(), "node-a");
        assert!(!roles.is_split());
    }

    #[test]
    fn a_repeated_address_does_not_count_as_a_second_node() {
        let roles = NodeRoles::choose(&addresses(&["node-a", "node-a"])).unwrap();

        assert!(!roles.is_split());
    }

    #[test]
    fn the_second_class_skips_repeats_of_the_first_address() {
        let roles = NodeRoles::choose(&addresses(&["node-a", "node-a", "node-c"])).unwrap();

        assert_eq!(roles.named(), "node-c");
    }

    #[test]
    fn three_reachable_nodes_still_split_the_classes() {
        let roles = NodeRoles::choose(&addresses(&["node-a", "node-b", "node-c"])).unwrap();

        assert!(roles.is_split());
    }

    #[test]
    fn no_reachable_node_is_refused() {
        assert_eq!(NodeRoles::choose(&[]), Err(SdkError::NoNodeAddress));
    }
}
