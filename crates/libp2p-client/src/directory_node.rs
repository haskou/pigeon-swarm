// SPDX-License-Identifier: AGPL-3.0-only
//! The adapter that speaks `/pigeon/directory/0` to a node over libp2p, on the
//! same connection rules as [`crate::libp2p_node`]: one swarm with a fresh
//! in-memory identity, one authenticated connection, the node peer id taken
//! from the handshake only.

use pigeon_net::directory::codec::{DirectoryClientCodec, protocol};
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse};

use pigeon_sdk::{
    error::TransportError,
    port::{DirectoryConnector, DirectoryNode, ViaClient},
};

use crate::{libp2p_node::Libp2pConnector, transport::Connection};

/// One authenticated connection to a node, speaking `/pigeon/directory/0`.
pub struct Libp2pDirectoryNode {
    connection: Connection<DirectoryClientCodec>,
}

impl Libp2pDirectoryNode {
    /// Dials `address` (a multiaddr ending in `/p2p/<peer-id>`) and waits for
    /// the handshake.
    ///
    /// # Errors
    /// [`TransportError`] for a malformed address, a failed or timed-out dial.
    pub async fn connect(address: &str) -> Result<Self, TransportError> {
        Ok(Self {
            connection: Connection::open(address, protocol()).await?,
        })
    }
}

impl DirectoryNode for Libp2pDirectoryNode {
    fn node_peer_id(&self) -> Vec<u8> {
        self.connection.peer().to_bytes()
    }

    async fn request(
        &mut self,
        request: DirectoryRequest,
        _via: &ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        self.connection.request(request).await
    }
}

impl DirectoryConnector for Libp2pConnector {
    type Node = Libp2pDirectoryNode;

    async fn connect_directory(
        &self,
        address: &str,
    ) -> Result<Libp2pDirectoryNode, TransportError> {
        Libp2pDirectoryNode::connect(address).await
    }
}
