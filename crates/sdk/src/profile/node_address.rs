// SPDX-License-Identifier: AGPL-3.0-only
//! The home of the node of the account: a caller that opens the account must take
//! the node from here when there is one. A file outside the encrypted profile is
//! not authenticated, so it may only give a start value to a profile that kept
//! none. It is the node
//! that a person chose (`Messenger::keep_node`) or that took the publication of the
//! account; the node of an inbox is written only when there is no record.
//!
//! One record, `node.address.v1`, in the `SQLCipher` database: `u8 format (1)
//! || u8 length || multiaddr bytes`. The reader refuses what the writer would
//! not write (another format byte, a length that does not match the record,
//! bytes after the address) and any address that is not a canonical node
//! address (`linking_code::canonical_address`: 1 to [`MAX_NODE_ADDRESS_BYTES`]
//! bytes, one encoding, ending in `/p2p/<peer id>`, ADR 0025 section 2.4, value
//! LV6). A damaged record is an error, never "no node", and nothing is
//! rewritten over it by a read.
//! The record is a plain value in the profile and no log line prints it:
//! [`StoredNode`] hides the address in `Debug` and the errors name none.

use std::fmt;

use libp2p_identity::PeerId;
use multiaddr::Multiaddr;
use pigeon_core::record::{RecordReader, RecordWriter};
use pigeon_platform::error_chain::chain_text;

use super::Profile;
use crate::{
    error::SdkError,
    linking_code::{canonical_address, check_node_address},
    node_address::{KnownNode, MAX_NODE_ADDRESS_BYTES},
};

/// The name of the record in the database.
const RECORD_NAME: &str = "node.address.v1";

/// The layout version byte.
const FORMAT: u8 = 1;

// The length of the address is one byte of the record, so the cap of a node
// address, the one bound of the contact card, the linking code and this
// record, must fit in it.
const _: () = assert!(MAX_NODE_ADDRESS_BYTES <= u8::MAX as usize);

/// A node address of the canonical form: the multiaddr and the peer id it ends
/// in. Built from a text only through [`StoredNode::from_text`] and read from
/// the profile only through [`Profile::stored_node`], so every value is
/// canonical. `Debug` prints neither part.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredNode {
    address: Multiaddr,
    peer_id: PeerId,
}

impl StoredNode {
    /// The node of `text`, or `None` unless `text` is a multiaddr of 1 to
    /// [`MAX_NODE_ADDRESS_BYTES`] bytes in canonical form whose last component
    /// is `/p2p/<peer id>`.
    #[must_use]
    pub fn from_text(text: &str) -> Option<Self> {
        let (address, peer_id) = check_node_address(text).ok()?;
        Some(Self { address, peer_id })
    }

    /// The node of a multiaddr in binary form, under the rule of [`StoredNode::from_text`].
    pub(super) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (address, peer_id) = canonical_address(bytes)?;
        Some(Self { address, peer_id })
    }

    /// The node of `known`, through the one check of [`StoredNode::from_text`]:
    /// what is written is always what the reader takes.
    pub(crate) fn of_known(known: &KnownNode) -> Result<Self, SdkError> {
        Self::from_text(&known.address()).ok_or(SdkError::NodeAddressMalformed)
    }

    /// The address of the node, ending in its `/p2p/<peer id>` component.
    #[must_use]
    pub const fn address(&self) -> &Multiaddr {
        &self.address
    }

    /// The peer id of the node, the last component of its address.
    #[must_use]
    pub const fn peer_id(&self) -> &PeerId {
        &self.peer_id
    }

    fn encode(&self) -> Result<Vec<u8>, SdkError> {
        let mut record = RecordWriter::new(FORMAT);
        record
            .put_prefixed_u8(self.address.as_ref())
            .map_err(|_| SdkError::NodeAddressMalformed)?;
        Ok(record.finish())
    }

    /// Reads a stored record: the exact layout above and a canonical address,
    /// or [`SdkError::NodeAddressMalformed`].
    fn decode(record: &[u8]) -> Result<Self, SdkError> {
        Self::parse(record).ok_or(SdkError::NodeAddressMalformed)
    }

    fn parse(record: &[u8]) -> Option<Self> {
        let mut reader = RecordReader::open(record, FORMAT).ok()?;
        let bytes = reader.prefixed_u8().ok()?;
        reader.finish().ok()?;
        Self::from_bytes(bytes)
    }
}

impl fmt::Debug for StoredNode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("StoredNode").finish_non_exhaustive()
    }
}

impl Profile {
    /// The node of the account, or `None` for a profile that kept none yet.
    /// Reads only the profile file.
    ///
    /// # Errors
    /// [`SdkError::NodeAddressMalformed`] for a stored record that is not
    /// exactly what the SDK writes (nothing is rewritten over it);
    /// [`SdkError::Store`] when the profile cannot be read.
    pub fn stored_node(&self) -> Result<Option<StoredNode>, SdkError> {
        self.database
            .get(RECORD_NAME)?
            .map(|record| StoredNode::decode(&record))
            .transpose()
    }

    /// Keeps `node` as the node of the account, replacing the kept one.
    ///
    /// # Errors
    /// [`SdkError::Store`] when the profile cannot be written: the kept one stays
    /// as it was.
    pub(crate) fn keep_node(&self, node: &StoredNode) -> Result<(), SdkError> {
        self.database.put(RECORD_NAME, &node.encode()?)?;
        Ok(())
    }

    /// Keeps `node` only when there is no record. A record that cannot be read
    /// is a record: it stays as it was. The check and the write are one
    /// transaction, so a node kept meanwhile is never replaced.
    fn keep_node_if_none(&self, node: &StoredNode) -> Result<(), SdkError> {
        self.database.put_if_absent(RECORD_NAME, &node.encode()?)?;
        Ok(())
    }

    /// Keeps the node at `address`, which took the publication of the account,
    /// in place of the kept one.
    pub(crate) fn remember_node(&self, address: &str) {
        self.remember(address, Self::keep_node);
    }

    /// Keeps the node at `address`, which an inbox reached, when there is no
    /// record: opening an inbox never replaces the node that a person chose.
    pub(crate) fn remember_node_if_none(&self, address: &str) {
        self.remember(address, Self::keep_node_if_none);
    }

    /// Runs `keep` on the node at `address` after a call reached it. An address
    /// that is not a canonical node address is not kept, and a failed write never
    /// fails the call that reached the node. The warning names no address.
    fn remember(
        &self,
        address: &str,
        keep: impl FnOnce(&Self, &StoredNode) -> Result<(), SdkError>,
    ) {
        let Some(node) = StoredNode::from_text(address) else {
            return;
        };
        if let Err(error) = keep(self, &node) {
            tracing::warn!(error = %chain_text(&error), "the node of the account was not kept");
        }
    }
}

#[cfg(test)]
mod tests;
