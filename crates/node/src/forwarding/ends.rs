// SPDX-License-Identifier: AGPL-3.0-only
//! The gate of an instance for a path (ADR 0040 section 2.10). A path is no
//! connection, so the connection gates never see its other end: each end asks here,
//! for the forwarder and for the proven peer.

use libp2p::PeerId;
use pigeon_crypto::node_pow::{PROOF_LEN, PowDifficulty, verify_node_proof};
use pigeon_net::forwarding::{PathJudge, PathNetwork};

use crate::{
    connection_gate::ConnectionPath,
    node_proof::{class::ConnectionClass, peer_key::node_key_of},
};

/// Whether a connection carries paths: a direct one, and on the public network
/// only one of the node class. `class` is `None` on a private network, whose gate
/// admitted the connection.
#[must_use]
pub const fn offers_paths(
    network: PathNetwork,
    path: ConnectionPath,
    class: Option<ConnectionClass>,
) -> bool {
    let is_admitted = match network {
        PathNetwork::Public => matches!(class, Some(ConnectionClass::Node)),
        PathNetwork::Private => true,
    };
    is_admitted && matches!(path, ConnectionPath::Direct)
}

/// The other end of a path of the public network: a node key with a proof of this
/// difficulty.
#[derive(Debug, Clone, Copy)]
pub struct PublicEnds {
    /// The least difficulty that this node accepts.
    pub accepted: PowDifficulty,
}

impl PathJudge for PublicEnds {
    fn admits_key(&self, peer: &PeerId) -> bool {
        node_key_of(peer).is_ok()
    }

    fn admits(&self, peer: &PeerId, proof: Option<&[u8; PROOF_LEN]>) -> bool {
        let (Ok(key), Some(proof)) = (node_key_of(peer), proof) else {
            return false;
        };
        verify_node_proof(&key, proof, self.accepted).is_ok()
    }
}

/// The other end of a path of a private network: any node key. The gate of such a
/// network knows no members, so it judges the connection of the hop and not the peer.
#[derive(Debug, Clone, Copy)]
pub struct PrivateEnds;

impl PathJudge for PrivateEnds {
    fn admits_key(&self, peer: &PeerId) -> bool {
        node_key_of(peer).is_ok()
    }

    fn admits(&self, _: &PeerId, proof: Option<&[u8; PROOF_LEN]>) -> bool {
        proof.is_none()
    }
}
