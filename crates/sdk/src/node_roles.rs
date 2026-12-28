// SPDX-License-Identifier: AGPL-3.0-only
//! Which reachable node takes which connection class (ADR 0021 section 2.13).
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
    /// node that keeps the device's own mailbox), the first address of another
    /// node takes class N. A node counts once, by its peer id when the address
    /// names one. With one distinct node, its first address takes both.
    ///
    /// # Errors
    /// [`SdkError::NoNodeAddress`] when `reachable` is empty.
    pub fn choose(reachable: &[String]) -> Result<Self, SdkError> {
        let distinct = distinct_nodes(reachable);
        let own = *distinct.first().ok_or(SdkError::NoNodeAddress)?;
        let named = distinct.get(1).copied().unwrap_or(own);
        Ok(Self {
            own: own.to_owned(),
            named: named.to_owned(),
        })
    }

    /// As [`NodeRoles::choose`], for a device that sends to a card whose nodes
    /// are `card_nodes`: the class U node, which keeps the own mailbox, is
    /// chosen **outside** the card, so the sender sends no class N traffic (the
    /// directory, the intro queue, the `Put`) to its own class U node while
    /// another node is reachable (spec section 4.5.12; ADR 0021 section 2.13).
    /// A node counts once, by its peer id when the address names one. When
    /// exactly one distinct node is reachable it takes both classes, as in
    /// [`NodeRoles::choose`].
    ///
    /// # Errors
    /// [`SdkError::NoNodeAddress`] when `reachable` is empty;
    /// [`SdkError::EveryReachableNodeIsACardNode`] when at least two distinct
    /// nodes are reachable and every one is a node of the card: no class U node
    /// is left that the sender's class N traffic does not reach.
    pub fn choose_for_card(reachable: &[String], card_nodes: &[&str]) -> Result<Self, SdkError> {
        let distinct = distinct_nodes(reachable);
        if distinct.len() <= 1 {
            return Self::choose(reachable);
        }
        let own = distinct
            .iter()
            .find(|address| !card_nodes.iter().any(|node| same_node(address, node)))
            .ok_or(SdkError::EveryReachableNodeIsACardNode)?;
        let named = distinct
            .iter()
            .find(|address| !same_node(address, own))
            .unwrap_or(own);
        Ok(Self {
            own: (*own).to_owned(),
            named: (*named).to_owned(),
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

    /// Whether `address` names the node that takes class U alone, by its text or its peer id: no
    /// class N request may go there (ADR 0021 section 2.13). Never while one node takes both
    /// classes.
    pub(crate) fn takes_class_u_only(&self, address: &str) -> bool {
        self.is_split() && same_node(address, &self.own)
    }
}

/// The addresses a check of the own `DeviceList` may ask, out of `reachable` in the order given to
/// [`NodeRoles::choose`]: one for each node, without the node that takes class U there. The check
/// names the account, and that node keeps the mailbox (ADR 0021 section 2.13.1). With one node,
/// that node.
pub(crate) fn check_nodes(reachable: &[String]) -> Vec<&str> {
    let mut distinct = distinct_nodes(reachable);
    // The first address takes class U, so its node is the first of the distinct ones.
    if distinct.len() > 1 {
        distinct.remove(0);
    }
    distinct
}

/// The first address of each node of `addresses`, in their order: two addresses of one node
/// ([`same_node`]) count once.
fn distinct_nodes(addresses: &[String]) -> Vec<&str> {
    let mut distinct: Vec<&str> = Vec::new();
    for address in addresses {
        if !distinct.iter().any(|seen| same_node(seen, address)) {
            distinct.push(address);
        }
    }
    distinct
}

/// The peer id an address ends in, after its last `/p2p/` segment.
fn peer_id_of(address: &str) -> Option<&str> {
    address.rsplit_once("/p2p/").map(|(_, peer_id)| peer_id)
}

/// Whether two addresses name one node: the same text, or the same peer id. It compares text,
/// not bytes as the grant of a mailbox does (`mailbox_vault/proven_node.rs`), because the
/// addresses here are as they were typed or written on a card and need not be canonical yet.
fn same_node(left: &str, right: &str) -> bool {
    left == right || peer_id_of(left).is_some_and(|peer_id| Some(peer_id) == peer_id_of(right))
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
    fn two_addresses_of_one_node_are_not_split_and_a_third_node_is_named() {
        let (lan, relay) = ("/ip4/10.0.0.1/tcp/1/p2p/A", "/ip4/1.1.1.1/tcp/9/p2p/A");
        let other = "/ip4/2.2.2.2/tcp/1/p2p/B";

        let one_node = NodeRoles::choose(&addresses(&[lan, relay])).unwrap();
        let two_nodes = NodeRoles::choose(&addresses(&[lan, relay, other])).unwrap();

        assert_eq!((one_node.own(), one_node.named()), (lan, lan));
        assert!(!one_node.is_split());
        assert_eq!((two_nodes.own(), two_nodes.named()), (lan, other));
        assert!(two_nodes.is_split());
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

    fn card_of(list: &[&'static str]) -> Vec<&'static str> {
        list.to_vec()
    }

    #[test]
    fn a_sender_keeps_its_own_mailbox_off_the_node_of_the_card() {
        let reachable = addresses(&["/ip4/1.1.1.1/tcp/1/p2p/A", "/ip4/2.2.2.2/tcp/1/p2p/B"]);
        let card = card_of(&["/ip4/1.1.1.1/tcp/1/p2p/A"]);

        let roles = NodeRoles::choose_for_card(&reachable, &card).unwrap();

        assert_eq!(roles.own(), "/ip4/2.2.2.2/tcp/1/p2p/B");
        assert_eq!(roles.named(), "/ip4/1.1.1.1/tcp/1/p2p/A");
        assert!(roles.is_split());
    }

    #[test]
    fn the_own_node_is_chosen_by_peer_id_when_the_card_names_another_address() {
        let reachable = addresses(&["/ip4/1.1.1.1/tcp/1/p2p/A", "/ip4/2.2.2.2/tcp/1/p2p/B"]);
        let card = card_of(&["/dns4/node-a.example/tcp/9/p2p/A"]);

        let roles = NodeRoles::choose_for_card(&reachable, &card).unwrap();

        assert_eq!(roles.own(), "/ip4/2.2.2.2/tcp/1/p2p/B");
    }

    #[test]
    fn a_sender_with_two_reachable_nodes_that_are_both_card_nodes_is_refused() {
        let reachable = addresses(&["node-a", "node-b"]);
        let card = card_of(&["node-b", "node-a"]);

        assert_eq!(
            NodeRoles::choose_for_card(&reachable, &card),
            Err(SdkError::EveryReachableNodeIsACardNode)
        );
    }

    #[test]
    fn one_reachable_node_takes_both_classes_even_when_it_is_a_card_node() {
        let reachable = addresses(&["node-a", "node-a"]);
        let card = card_of(&["node-a"]);

        let roles = NodeRoles::choose_for_card(&reachable, &card).unwrap();

        assert_eq!((roles.own(), roles.named()), ("node-a", "node-a"));
        assert!(!roles.is_split());
    }

    #[test]
    fn only_the_own_node_of_split_roles_takes_class_u_only_by_address_or_peer_id() {
        let (own, named) = ("/ip4/1.1.1.1/tcp/1/p2p/A", "/ip4/2.2.2.2/tcp/1/p2p/B");
        let split = NodeRoles::choose(&addresses(&[own, named])).unwrap();
        let one_node = NodeRoles::choose(&addresses(&[own])).unwrap();

        assert!(split.takes_class_u_only(own));
        assert!(split.takes_class_u_only("/dns4/node-a.example/tcp/9/p2p/A"));
        assert!(!split.takes_class_u_only(named));
        assert!(!split.takes_class_u_only("/ip4/1.1.1.1/tcp/1/p2p/C"));
        assert!(!one_node.takes_class_u_only(own));
    }

    #[test]
    fn no_reachable_node_is_refused_for_a_card_too() {
        assert_eq!(
            NodeRoles::choose_for_card(&[], &["node-a"]),
            Err(SdkError::NoNodeAddress)
        );
    }
}
