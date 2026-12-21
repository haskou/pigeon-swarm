// SPDX-License-Identifier: AGPL-3.0-only
//! The key of an authenticated remote `PeerId` (ADR 0034 section 2.4 item 2;
//! networks design 4.2.3 rule 6): exactly 38 bytes, `00 24 08 01 12 20 || key`,
//! which is the one encoding of an Ed25519 key (decode then re-encode gives the
//! same bytes), then `pigeon_crypto::node_pow::check_node_key`. Checked on every
//! connection of the public instance before any stream, whatever its class.

use libp2p::PeerId;
use pigeon_crypto::node_pow::{NodeKeyRefusal, check_node_key};
use pigeon_proto::invitation::{PEER_ID_BYTES, ed25519_key_of_peer_id};

/// The length of the `PeerId` of an Ed25519 key, held by `pigeon_proto`.
pub const PEER_ID_LEN: usize = PEER_ID_BYTES;

/// Why a remote `PeerId` is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PeerKeyRefusal {
    /// Not 38 bytes.
    #[error("the remote PeerId is not 38 bytes")]
    Length,
    /// 38 bytes that are not the one encoding of an Ed25519 key.
    #[error("the remote PeerId is not the encoding of an Ed25519 key")]
    Encoding,
    /// The key is not a node key.
    #[error("the remote PeerId holds a key that is not a node key")]
    Key(#[source] NodeKeyRefusal),
}

/// The 32 key bytes of `peer`, when it is the one encoding of a canonical
/// Ed25519 point that is not of small order.
///
/// # Errors
/// [`PeerKeyRefusal`], in the order of the checks: the length, the encoding,
/// the key.
pub fn node_key_of(peer: &PeerId) -> Result<[u8; 32], PeerKeyRefusal> {
    let bytes = peer.to_bytes();
    if bytes.len() != PEER_ID_LEN {
        return Err(PeerKeyRefusal::Length);
    }
    let key = *ed25519_key_of_peer_id(&bytes).ok_or(PeerKeyRefusal::Encoding)?;
    check_node_key(&key).map_err(PeerKeyRefusal::Key)?;
    Ok(key)
}

#[cfg(test)]
mod tests;
