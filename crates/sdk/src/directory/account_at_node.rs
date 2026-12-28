// SPDX-License-Identifier: AGPL-3.0-only
//! Whether a node holds an account: one question to one node, apart from any
//! profile, so a front end can tell a node that does not have the account from
//! a node that did not answer.

use super::{DirectoryClient, FetchKind, claim::account_of_claim, if_held::fetch_if_held};
use crate::{
    error::SdkError,
    peer::verify_identity_doc,
    port::{DirectoryConnector, NetworkEntry},
};

/// What a node said about an account ([`account_at_node`]).
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the two answers of a node, which a front end must each act on: a third one must break its build, never fall into a default arm"
)]
pub enum AccountAtNode {
    /// The node served an `IdentityDoc` of the account, and it verifies. It may
    /// be an older one than the account has now.
    ///
    /// It is no proof that the node serves the account: the records are public,
    /// so a node can copy them, and a node can lie.
    Held,
    /// The node answered that it holds no `IdentityDoc` of the account.
    NotHeld,
}

/// Asks the node at `node_address` for the `IdentityDoc` of the account
/// `account_id` in the network of `entry`, and verifies what it serves.
///
/// It makes one fetch on one connection of its own, which it opens with
/// `connector` and drops at the end. It asks for no device list, publishes
/// nothing and stores nothing, and it needs no profile and no
/// [`Handle`](crate::Handle), so a node that does not answer holds up no other
/// call. How long it waits for a node is the limit of the connector.
///
/// The node learns that this account was asked for, from this internet address,
/// at this time.
///
/// [`AccountAtNode::Held`] is no proof that the node serves the account: the
/// records are public, and a node can lie.
///
/// # Errors
/// Every error means that there is no usable answer, never that the node does
/// not hold the account. [`SdkError::Transport`] when the node cannot be
/// reached, does not answer in time, refuses with any other code or answers
/// something else; [`SdkError::PeerRecord`] when the bytes it served do not
/// verify or are the document of another account.
pub async fn account_at_node<C: DirectoryConnector>(
    connector: &C,
    entry: NetworkEntry<'_>,
    node_address: &str,
    account_id: [u8; 32],
) -> Result<AccountAtNode, SdkError> {
    let node = connector.connect_directory(entry, node_address).await?;
    let mut directory = DirectoryClient::new(node);
    let Some(document) = fetch_if_held(&mut directory, FetchKind::IdentityDoc, account_id).await?
    else {
        return Ok(AccountAtNode::NotHeld);
    };
    let account = account_of_claim(&document, &account_id)?;
    verify_identity_doc(&document, &account, None, None)?;
    Ok(AccountAtNode::Held)
}

#[cfg(test)]
mod tests;
