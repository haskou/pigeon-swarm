// SPDX-License-Identifier: AGPL-3.0-only
//! The check E2 of ADR 0025 section 2.7: the node of a code is the peer the
//! code names, or nothing is sent.

use libp2p::{Multiaddr, multiaddr::Protocol};

use super::LinkingError;
use crate::port::{LinkingConnector, LinkingNode};

/// Connects to the node at `address`, a multiaddr whose last component is
/// `/p2p/<peer id>`, and checks that the connection authenticated as that peer
/// id (ADR 0025 section 2.7, E2). A network attacker that answers in the node's
/// place cannot, because it cannot prove the peer id.
///
/// The adapter already refuses a node that proves another id; this function
/// states the rule again on the proven id, so an adapter that forgot it cannot
/// pass.
///
/// # Errors
///
/// [`LinkingError::Transport`] if the address is not a multiaddr ending in a
/// peer id, or the node cannot be reached;
/// [`LinkingError::PeerIdMismatch`] if the connection proved another peer id.
pub async fn connect_to_node<C: LinkingConnector>(
    connector: &C,
    address: &Multiaddr,
) -> Result<C::Node, LinkingError> {
    let Some(Protocol::P2p(expected)) = address.iter().last() else {
        return Err(crate::error::TransportError::InvalidAddress.into());
    };
    let node = connector.connect_linking(&address.to_string()).await?;
    if node.node_peer_id() != expected.to_bytes() {
        return Err(LinkingError::PeerIdMismatch);
    }
    Ok(node)
}
