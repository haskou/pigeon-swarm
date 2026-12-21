// SPDX-License-Identifier: AGPL-3.0-only
//! The `PeerId` that an entry pins: the identity multihash of an Ed25519 public
//! key, 38 bytes. The length and the layout have this one home; the entry
//! reader, the store that keys a held token by the issuer and the node that
//! judges a remote peer all read them here.

/// Bytes of the Ed25519 public key a `PeerId` carries.
pub const ED25519_KEY_BYTES: usize = 32;

/// The bytes before the key: the identity multihash function code (0x00) and
/// the digest length (36), then the protobuf header of an Ed25519 public key
/// (type 1, 32 bytes).
const HEADER: [u8; 6] = [0x00, 0x24, 0x08, 0x01, 0x12, 0x20];

/// Bytes of a `PeerId` of an Ed25519 key: the header and the key.
pub const PEER_ID_BYTES: usize = HEADER.len() + ED25519_KEY_BYTES;

const _: () = assert!(PEER_ID_BYTES == 38);

/// The key of `peer_id`, when it is exactly the `PeerId` encoding of an Ed25519
/// public key: [`PEER_ID_BYTES`] long and starting with the fixed header, the
/// one encoding of such a key. The key is not judged as a curve point here.
#[must_use]
pub fn ed25519_key_of_peer_id(peer_id: &[u8]) -> Option<&[u8; ED25519_KEY_BYTES]> {
    peer_id.strip_prefix(&HEADER)?.try_into().ok()
}
