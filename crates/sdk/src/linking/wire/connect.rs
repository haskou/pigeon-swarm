// SPDX-License-Identifier: AGPL-3.0-only
//! The check E2 of ADR 0025 section 2.7: the node of a code is the peer the
//! code names, or nothing is sent.

use multiaddr::{Multiaddr, Protocol};

use super::LinkingError;
use crate::{
    identifiers::NetworkId,
    node_address::check_addressed_peer,
    port::{LinkingConnector, LinkingNode},
};

/// Connects to the node at `address`, a multiaddr whose last component is
/// `/p2p/<peer id>`, and checks that the connection authenticated as that peer
/// id (ADR 0025 section 2.7, E2). A network attacker that answers in the node's
/// place cannot, because it cannot prove the peer id.
///
/// The adapter already refuses a node that proves another id; this function
/// states the rule again on the proven id (`check_addressed_peer`, the one rule
/// of the SDK), so an adapter that forgot it cannot pass. The answer stays the
/// linking refusal E2.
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
    // The device of a code may be in no list, so a linking runs in the public network.
    let node = connector
        .connect_linking(&NetworkId::public(), &address.to_string())
        .await?;
    check_addressed_peer(&node.node_peer_id(), &expected.to_bytes())
        .map_err(|_| LinkingError::PeerIdMismatch)?;
    Ok(node)
}
