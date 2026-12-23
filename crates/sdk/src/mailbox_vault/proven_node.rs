// SPDX-License-Identifier: AGPL-3.0-only
//! Which node a mailbox is registered at (ADR 0021 sections 2.3 and 2.5.1): the
//! peer id is the node, and an address is only a way to reach it.
//!
//! A record of an accepted version is written for a [`ProvenNode`] and for
//! nothing else, so it can only name a peer id that a handshake proved. A
//! question asked before the dial uses [`peer_id_of`] of the address: the dial
//! refuses a node that proves another id, so the two are equal.

use pigeon_crypto::write_grant::GrantNode;
#[cfg(any(test, feature = "test-support"))]
use pigeon_store::error::{MailboxError, StoreError};

use crate::{
    error::{SdkError, TransportError},
    grant_node::node_of_address,
    linking_code::canonical_address,
    node_address::check_addressed_peer,
    port::OwnMailboxNode,
};

/// The node of an open class U connection: the peer id its handshake proved and
/// the address it was reached at, as a grant names it.
pub(crate) struct ProvenNode {
    peer_id: Vec<u8>,
    address: GrantNode,
}

impl ProvenNode {
    /// The node of `connection`, which was opened to `address`.
    ///
    /// # Errors
    /// [`SdkError::GrantNodeInvalid`] for an address that is not canonical;
    /// [`SdkError::Transport`] with `NodeIdChanged` when the connection names no
    /// node or another one than the address.
    pub(crate) fn of(connection: &impl OwnMailboxNode, address: &str) -> Result<Self, SdkError> {
        let address = node_of_address(address)?;
        let addressed = peer_id_of(&address).ok_or(SdkError::GrantNodeInvalid)?;
        let proven = connection.node_peer_id().unwrap_or_default();
        check_addressed_peer(&proven, &addressed).map_err(TransportError::connect)?;
        Ok(Self {
            peer_id: proven,
            address,
        })
    }

    /// The node `address` names, as a connection to it would prove it: for tests
    /// that record a registration with no connection.
    ///
    /// # Errors
    /// [`MailboxError::OwnMailboxMalformed`] for an address that is not canonical.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn for_tests(address: &str) -> Result<Self, StoreError> {
        let malformed = StoreError::Mailbox(MailboxError::OwnMailboxMalformed);
        let address = node_of_address(address).map_err(|_| malformed)?;
        let peer_id = peer_id_of(&address).ok_or(malformed)?;
        Ok(Self { peer_id, address })
    }

    /// The bytes of the proven peer id.
    pub(crate) fn peer_id(&self) -> &[u8] {
        &self.peer_id
    }

    /// The address, as a grant names it.
    pub(crate) const fn address(&self) -> &GrantNode {
        &self.address
    }
}

/// The bytes of the peer id `node` ends in, or `None` when it is not a canonical
/// node address.
pub(crate) fn peer_id_of(node: &GrantNode) -> Option<Vec<u8>> {
    canonical_address(node.as_bytes()).map(|(_address, peer_id)| peer_id.to_bytes())
}

/// Whether `left` and `right` are addresses of one node. Bytes that are no
/// canonical address name no node, so they are the same as nothing.
pub(crate) fn same_node(left: &GrantNode, right: &GrantNode) -> bool {
    peer_id_of(left).is_some_and(|peer_id| Some(peer_id) == peer_id_of(right))
}

#[cfg(test)]
pub(crate) mod tests;
