// SPDX-License-Identifier: AGPL-3.0-only
//! What the first-use rule needs from the network: the id that a node proves and the address of
//! the connection that proved it.

use std::future::Future;

use libp2p_identity::PeerId;
use multiaddr::Multiaddr;
use pigeon_crypto::clock::MaybeSend;

use crate::{error::TransportError, node_address::NodeEndpoint};

/// A node that a probe reached: the id its handshake proved and the address of that connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbedNode {
    peer_id: PeerId,
    address: Multiaddr,
}

impl ProbedNode {
    /// The node whose handshake on the connection to `address` proved `peer_id`. `address` is the
    /// address that was connected (an IP address and a port), never one taken from the node.
    #[must_use]
    pub const fn new(peer_id: PeerId, address: Multiaddr) -> Self {
        Self { peer_id, address }
    }

    /// The id the handshake proved.
    #[must_use]
    pub const fn peer_id(&self) -> &PeerId {
        &self.peer_id
    }

    /// The address of the connection, without the id.
    #[must_use]
    pub const fn address(&self) -> &Multiaddr {
        &self.address
    }
}

/// Reaches a node by its endpoint, without an id, and reports the id its handshake proved.
pub trait NodeProbe: Send + Sync {
    /// Connects to `endpoint`, takes the node id from the authenticated handshake together with
    /// the address of the connection, and closes.
    fn authenticated_node(
        &self,
        endpoint: &NodeEndpoint,
    ) -> impl Future<Output = Result<ProbedNode, TransportError>> + MaybeSend;
}
