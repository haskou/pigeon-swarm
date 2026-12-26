// SPDX-License-Identifier: AGPL-3.0-only
//! Asks one node whether it has an account, apart from the open account and
//! from its connections.
//!
//! The question goes over a connector of its own, in which the asked node is
//! the one typed node. The connector that the account library holds keeps its
//! typed node, so an open account on a node of the local network goes on. The
//! library is asked nothing, so a silent node holds up no other call.
//!
//! The node learns that this account was asked for, from this internet address.
//! Nothing is logged: not the node, not the account and not the reason.

use std::time::Duration;

use pigeon_sdk::directory::{AccountAtNode, account_at_node};
use pigeon_sdk::error::SdkError;
use pigeon_sdk::port::NetworkEntry;

use super::connector::Connector;
use crate::port::chat::AccountKey;

/// The longest wait for the answer of one node.
pub(super) const ANSWER_LIMIT: Duration = Duration::from_secs(30);

/// What one node said about the account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NodeSays {
    /// It has the account.
    Held,
    /// It does not have the account.
    NotHeld,
    /// Nothing that can be used: it did not answer in time, it refused, or what
    /// it served does not verify.
    NoAnswer,
}

/// Asks the node at the address `node` whether it has the account `own`.
pub(super) async fn ask(node: &str, own: AccountKey) -> NodeSays {
    let connector = Connector::new();
    connector.type_node(node);
    let answer = account_at_node(&connector, NetworkEntry::public(), node, *own.bytes());
    tokio::time::timeout(ANSWER_LIMIT, answer)
        .await
        .map_or(NodeSays::NoAnswer, |answer| says(&answer))
}

/// The word of the node in `answer`. Every error is no answer: none of them
/// says that the node does not have the account.
const fn says(answer: &Result<AccountAtNode, SdkError>) -> NodeSays {
    match answer {
        Ok(AccountAtNode::Held) => NodeSays::Held,
        Ok(AccountAtNode::NotHeld) => NodeSays::NotHeld,
        Err(_) => NodeSays::NoAnswer,
    }
}

#[cfg(test)]
mod tests;
