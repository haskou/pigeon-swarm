// SPDX-License-Identifier: AGPL-3.0-only
//! The stored form of a node: the endpoint and the id its handshake proved. The stored text is
//! the one place a typed address becomes a full address, and it always keeps the id.

use libp2p_identity::PeerId;
use multiaddr::{Multiaddr, Protocol};

use super::{NodeAddressError, NodeEndpoint};

/// The characters at the end of a node id that are shown to a person to compare. A key whose id
/// ends in the same few characters as another can be ground in minutes, so a short form of fewer
/// than 16 characters would let an impostor pass the comparison; 16 characters (about 94 bits of
/// the base58 text) cannot be ground.
pub const SHORT_ID_CHARACTERS: usize = 16;

/// The most bytes a stored node address has in its binary multiaddr form: the one cap of the
/// addresses that a contact card, a linking code and a kept node hold, so a node that is stored
/// here can always be written to them. A name near the limit of a name does not fit it once the
/// port and the node id follow.
pub const MAX_NODE_ADDRESS_BYTES: usize = crate::linking_code::MAX_ADDRESS_BYTES;

/// A node endpoint with the node id that the authenticated handshake showed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownNode {
    endpoint: NodeEndpoint,
    peer_id: PeerId,
}

impl KnownNode {
    /// The node at `endpoint` whose handshake proved `peer_id`, when its stored address fits
    /// [`MAX_NODE_ADDRESS_BYTES`]. The one constructor, so the one check of the cap: only code
    /// that has just read the id from an authenticated handshake, or from a stored address,
    /// calls it, and [`KnownNode::parse`] and the first use of a node both pass through it.
    ///
    /// # Errors
    /// [`NodeAddressError::AddressTooLong`] when the address with its port and `/p2p/<node id>`
    /// is longer than [`MAX_NODE_ADDRESS_BYTES`] in binary form.
    pub(crate) fn checked(
        endpoint: NodeEndpoint,
        peer_id: PeerId,
    ) -> Result<Self, NodeAddressError> {
        let length = endpoint.multiaddr().with(Protocol::P2p(peer_id)).len();
        if length > MAX_NODE_ADDRESS_BYTES {
            return Err(NodeAddressError::AddressTooLong);
        }
        Ok(Self { endpoint, peer_id })
    }

    /// The node of a stored address.
    ///
    /// # Errors
    /// [`NodeAddressError`] unless `stored` is exactly an address that [`KnownNode::address`]
    /// writes, within [`MAX_NODE_ADDRESS_BYTES`].
    pub fn parse(stored: &str) -> Result<Self, NodeAddressError> {
        let address: Multiaddr = stored
            .parse()
            .map_err(|_| NodeAddressError::NotAStoredAddress)?;
        let mut parts = address.iter();
        let (Some(host), Some(Protocol::Tcp(port)), Some(Protocol::P2p(peer_id)), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(NodeAddressError::NotAStoredAddress);
        };
        let host = match host {
            Protocol::Dns(name) => name.into_owned(),
            Protocol::Ip4(address) => address.to_string(),
            _ => return Err(NodeAddressError::NotAStoredAddress),
        };
        let endpoint = NodeEndpoint::parse(&format!("{host}:{port}"))
            .map_err(|_| NodeAddressError::NotAStoredAddress)?;
        let known =
            Self::checked(endpoint, peer_id).map_err(|_| NodeAddressError::NotAStoredAddress)?;
        // One text per node: what is read must be what `address` writes.
        if known.address() == stored {
            Ok(known)
        } else {
            Err(NodeAddressError::NotAStoredAddress)
        }
    }

    /// The stored address: the multiaddr of the endpoint and `/p2p/<node id>`.
    #[must_use]
    pub fn address(&self) -> String {
        format!("{}/p2p/{}", self.endpoint.multiaddr(), self.peer_id)
    }

    /// The endpoint that was typed.
    #[must_use]
    pub const fn endpoint(&self) -> &NodeEndpoint {
        &self.endpoint
    }

    /// The id of the node.
    #[must_use]
    pub const fn peer_id(&self) -> &PeerId {
        &self.peer_id
    }

    /// The last characters of the id, for a person to compare.
    #[must_use]
    pub fn short_id(&self) -> String {
        short_id(&self.peer_id)
    }
}

/// The last [`SHORT_ID_CHARACTERS`] characters of the text of `peer_id`.
pub(super) fn short_id(peer_id: &PeerId) -> String {
    last_characters(&peer_id.to_string())
}

/// The last [`SHORT_ID_CHARACTERS`] characters of `text`, all of it when it is shorter.
pub(super) fn last_characters(text: &str) -> String {
    let skipped = text.chars().count().saturating_sub(SHORT_ID_CHARACTERS);
    text.chars().skip(skipped).collect()
}
