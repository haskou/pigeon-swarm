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

/// A node endpoint with the node id that the authenticated handshake showed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownNode {
    endpoint: NodeEndpoint,
    peer_id: PeerId,
}

impl KnownNode {
    /// The node at `endpoint` whose handshake proved `peer_id`. Crate-private: only code that
    /// has just read the id from an authenticated handshake, or from a stored address, builds one.
    #[must_use]
    pub(crate) const fn new(endpoint: NodeEndpoint, peer_id: PeerId) -> Self {
        Self { endpoint, peer_id }
    }

    /// The node of a stored address.
    ///
    /// # Errors
    /// [`NodeAddressError`] unless `stored` is exactly an address that [`KnownNode::address`]
    /// writes.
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
        let known = Self::new(endpoint, peer_id);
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
