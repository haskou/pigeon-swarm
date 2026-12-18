// SPDX-License-Identifier: AGPL-3.0-only
//! What the first-use rule needs from the network: the id that a node proves.

use std::future::Future;

use libp2p_identity::PeerId;
use pigeon_crypto::clock::MaybeSend;

use crate::{error::TransportError, node_address::NodeEndpoint};

/// Reaches a node by its endpoint, without an id, and reports the id its handshake proved.
pub trait NodeProbe: Send + Sync {
    /// Connects to `endpoint`, takes the node id from the authenticated handshake, and closes.
    fn authenticated_peer(
        &self,
        endpoint: &NodeEndpoint,
    ) -> impl Future<Output = Result<PeerId, TransportError>> + MaybeSend;
}
