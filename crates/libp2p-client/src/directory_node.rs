// SPDX-License-Identifier: AGPL-3.0-only
//! The adapter that speaks `/pigeon/directory/0` to a node over libp2p, on the
//! same connection rules as [`crate::libp2p_node`]: one swarm with a fresh
//! in-memory identity, one authenticated connection, the node peer id taken
//! from the handshake only.

use pigeon_net::directory::codec::DirectoryClientCodec;
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse};

use pigeon_sdk::{
    error::TransportError,
    port::{DirectoryNode, ViaClient},
};

use crate::{offer::directory_offer, resolve::Admission, transport::Connection};

/// One authenticated connection to a node, speaking `/pigeon/directory/0`.
pub struct Libp2pDirectoryNode {
    connection: Connection<DirectoryClientCodec>,
}

impl Libp2pDirectoryNode {
    /// Dials `address` (a multiaddr ending in `/p2p/<peer-id>`) and waits for the handshake.
    /// `floor` is the lowest version of the directory protocol that the connection accepts (ADR
    /// 0012 section 10.2, row V10). `admission` says who wrote `address` and judges every address
    /// a name in it resolves to.
    ///
    /// # Errors
    /// [`TransportError`] for a floor above the version of this release, a malformed address, a
    /// failed or timed-out dial.
    pub async fn connect_with_floor(
        address: &str,
        floor: u32,
        admission: Admission,
    ) -> Result<Self, TransportError> {
        let offer = directory_offer(floor).map_err(TransportError::connect)?;
        Ok(Self {
            connection: Connection::open(address, offer, admission).await?,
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
