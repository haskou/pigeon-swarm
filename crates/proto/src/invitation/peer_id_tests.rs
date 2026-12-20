// SPDX-License-Identifier: AGPL-3.0-only
//! The one rule of the 38-byte `PeerId` of an Ed25519 key, and the id that an
//! entry hands to the store and the node.

use super::{
    ED25519_KEY_BYTES, PEER_ID_BYTES, ed25519_key_of_peer_id,
    tests::KEY_A,
    write_tests::{ip4_entry, ip6_entry},
};

/// The `PeerId` of an Ed25519 key, byte by byte: the identity multihash code
/// and length, the protobuf header of the key, and the key.
fn peer_id_of(key: &[u8; 32]) -> Vec<u8> {
    let mut bytes = vec![0x00, 0x24, 0x08, 0x01, 0x12, 0x20];
    bytes.extend_from_slice(key);
    bytes
}

#[test]
fn a_peer_id_of_the_one_encoding_gives_its_key() {
    let peer_id = peer_id_of(&KEY_A);

    assert_eq!(peer_id.len(), PEER_ID_BYTES);
    assert_eq!(ed25519_key_of_peer_id(&peer_id), Some(&KEY_A));
    assert_eq!(KEY_A.len(), ED25519_KEY_BYTES);
}

#[test]
fn a_peer_id_one_byte_short_or_long_or_empty_gives_no_key() {
    let peer_id = peer_id_of(&KEY_A);

    assert_eq!(ed25519_key_of_peer_id(&peer_id[..PEER_ID_BYTES - 1]), None);
    assert_eq!(
        ed25519_key_of_peer_id(&[peer_id.clone(), vec![0]].concat()),
        None
    );
    assert_eq!(ed25519_key_of_peer_id(&[]), None);
}

#[test]
fn a_peer_id_with_any_changed_header_byte_gives_no_key() {
    for position in 0..PEER_ID_BYTES - ED25519_KEY_BYTES {
        let mut peer_id = peer_id_of(&KEY_A);
        peer_id[position] ^= 1;

        assert_eq!(ed25519_key_of_peer_id(&peer_id), None, "byte {position}");
    }
}

#[test]
fn an_entry_hands_over_the_peer_id_it_ends_in() {
    for entry in [ip4_entry(4, 4001), ip6_entry(7)] {
        let bytes = entry.as_ref();

        assert_eq!(
            entry.peer_id_bytes()[..],
            bytes[bytes.len() - PEER_ID_BYTES..]
        );
        assert_eq!(entry.peer_id_bytes().as_slice(), peer_id_of(&KEY_A));
    }
}
