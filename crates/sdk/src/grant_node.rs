// SPDX-License-Identifier: AGPL-3.0-only
//! The node a write grant names (ADR 0021 section 2.16.1): the one canonical
//! check of its bytes and the two conversions between them and the address text
//! a connector dials.
//!
//! The grant carries the binary multiaddr of the node that holds the grantor's
//! mailbox, and a `Put` with that grant goes to that node and no other. The
//! crypto layer checks only the length of the field; whether the bytes are a
//! node address is decided here, once, with [`canonical_address`], the check the
//! linking code and the contact card use: 1 to 255 bytes, parses, re-encodes to
//! exactly the same bytes and ends in `/p2p/<peer id>`. It runs where a grant is
//! built ([`node_of_address`]: this device refuses to name a node that is not
//! canonical), before a received grant is stored or kept from a sibling
//! (`Vault::store_received_grant`, `Vault::store_received_grant_in` and
//! `new_device_draft::carried::store`), and on load before every `Put`
//! (`Vault::received_grant`, then [`address_of_node`]). No error or log line
//! carries an address.

use pigeon_crypto::write_grant::GrantNode;
use pigeon_store::error::{MailboxError, StoreError};

use crate::{
    error::SdkError,
    linking_code::{canonical_address, check_node_address},
};

/// The node of a grant for the node address `text`, the address this device's
/// mailbox is registered at.
///
/// # Errors
/// [`SdkError::GrantNodeInvalid`] unless `text` is a canonical node address.
pub(crate) fn node_of_address(text: &str) -> Result<GrantNode, SdkError> {
    let (address, _peer_id) = check_node_address(text).map_err(|_| SdkError::GrantNodeInvalid)?;
    GrantNode::new(address.as_ref()).map_err(|_| SdkError::GrantNodeInvalid)
}

/// The address text of `node` to dial, or `None` when its bytes are not a
/// canonical node address.
pub(crate) fn address_of_node(node: &GrantNode) -> Option<String> {
    canonical_address(node.as_bytes()).map(|(address, _peer_id)| address.to_string())
}

/// Whether `node` is a canonical node address.
pub(crate) fn is_canonical(node: &GrantNode) -> bool {
    canonical_address(node.as_bytes()).is_some()
}

/// Lets a received grant through only when its node is canonical.
///
/// # Errors
/// [`MailboxError::ReceivedGrantMalformed`] for a node that is not.
pub(crate) fn require_canonical(node: &GrantNode) -> Result<(), StoreError> {
    if is_canonical(node) {
        Ok(())
    } else {
        Err(StoreError::Mailbox(MailboxError::ReceivedGrantMalformed))
    }
}

/// A canonical node for tests: the node `test_profile_net::address(index)` names.
#[cfg(test)]
pub(crate) fn node_for_tests(index: u8) -> GrantNode {
    node_of_address(&crate::test_profile_net::address(index)).expect("a canonical test address")
}

/// Appends the node field of `node_for_tests(index)` to the hand-laid grant `record`:
/// the length byte and the node.
#[cfg(test)]
pub(crate) fn append_node_for_tests(record: &mut Vec<u8>, index: u8) {
    let node = node_for_tests(index);
    record.push(u8::try_from(node.as_bytes().len()).expect("a node is at most 255 bytes"));
    record.extend_from_slice(node.as_bytes());
}

#[cfg(test)]
mod tests;
