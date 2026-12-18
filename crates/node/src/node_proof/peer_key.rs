// SPDX-License-Identifier: AGPL-3.0-only
//! The key of an authenticated remote `PeerId` (ADR 0034 section 2.4 item 2;
//! networks design 4.2.3 rule 6): exactly 38 bytes, `00 24 08 01 12 20 || key`,
//! which is the one encoding of an Ed25519 key (decode then re-encode gives the
//! same bytes), then `pigeon_crypto::node_pow::check_node_key`. Checked on every
//! connection of the public instance before any stream, whatever its class.

use libp2p::PeerId;
use pigeon_crypto::node_pow::{NodeKeyRefusal, check_node_key};

/// The length of the `PeerId` of an Ed25519 key.
pub const PEER_ID_LEN: usize = 38;

/// The bytes before the key: the identity multihash code and its length, then
/// the protobuf key type Ed25519 and the key length.
const PEER_ID_PREFIX: [u8; 6] = [0x00, 0x24, 0x08, 0x01, 0x12, 0x20];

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
    let (prefix, key) = bytes.split_at(PEER_ID_PREFIX.len());
    if prefix != PEER_ID_PREFIX {
        return Err(PeerKeyRefusal::Encoding);
    }
    let key: [u8; 32] = key.try_into().map_err(|_| PeerKeyRefusal::Length)?;
    check_node_key(&key).map_err(PeerKeyRefusal::Key)?;
    Ok(key)
}

#[cfg(test)]
mod tests;
