// SPDX-License-Identifier: AGPL-3.0-only
//! The node the account was last published on or reached for its inbox, kept in
//! the profile so a restart does not ask for it again.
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
use pigeon_core::record::{LayoutError, RecordReader, RecordWriter};
use pigeon_platform::error_chain::chain_text;

use super::Profile;
use crate::{
    error::SdkError,
    linking_code::{canonical_address, check_node_address},
    node_address::MAX_NODE_ADDRESS_BYTES,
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

    fn encode(&self) -> Result<Vec<u8>, LayoutError> {
        let mut record = RecordWriter::new(FORMAT);
        record.put_prefixed_u8(self.address.as_ref())?;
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
        let (address, peer_id) = canonical_address(bytes)?;
        Some(Self { address, peer_id })
    }
}

impl fmt::Debug for StoredNode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("StoredNode").finish_non_exhaustive()
    }
}

impl Profile {
    /// The node the account was last published on or reached for its inbox, or
    /// `None` for a profile that kept none yet. Reads only the profile file.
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
    /// [`SdkError::Store`] when the profile cannot be written.
    pub(crate) fn keep_node(&self, node: &StoredNode) -> Result<(), SdkError> {
        let record = node.encode().map_err(|_| SdkError::NodeAddressMalformed)?;
        self.database.put(RECORD_NAME, &record)?;
        Ok(())
    }

    /// Keeps the node at `address` after a call reached it. An address that is
    /// not a canonical node address is not kept, and a failed write never fails
    /// the call that reached the node: the record only spares the user the
    /// question after a restart. The warning names no address.
    pub(crate) fn remember_node(&self, address: &str) {
        let Some(node) = StoredNode::from_text(address) else {
            return;
        };
        if let Err(error) = self.keep_node(&node) {
            tracing::warn!(error = %chain_text(&error), "the node of the account was not kept");
        }
    }
}

#[cfg(test)]
mod tests;
