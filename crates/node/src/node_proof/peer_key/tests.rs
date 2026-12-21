// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the remote `PeerId` check (ADR 0034 section 2.4 item 2 and section
//! 4.6, "Binding of the puzzle key"): the length, the one encoding, and that the
//! key reaches the point check, with no point work before the length.

use libp2p::PeerId;
use pigeon_crypto::{node_pow::NodeKeyRefusal, work_count};

use super::*;
use crate::identity::proof::test_vectors::{
    FAST_153, FAST_252, ORDER_8_POINT, ed25519_peer_id_bytes,
};

fn peer(bytes: &[u8]) -> PeerId {
    PeerId::from_bytes(bytes).expect("libp2p takes the multihash")
}

fn key_checks() -> u32 {
    work_count::take().canonical_key_checks
}

#[test]
fn a_real_ed25519_peer_id_gives_its_key_and_libp2p_agrees_with_the_vectors() {
    for fast in [&FAST_252, &FAST_153] {
        let peer_id = fast.peer_id();
        assert_eq!(peer_id.to_bytes(), ed25519_peer_id_bytes(&fast.public));
        assert_eq!(peer_id.to_bytes().len(), PEER_ID_LEN);
        work_count::reset();
        assert_eq!(node_key_of(&peer_id), Ok(fast.public));
        assert_eq!(key_checks(), 1);
    }
}

#[test]
fn a_peer_id_that_is_not_38_bytes_is_refused_before_any_point_work() {
    let mut sha256 = vec![0x12, 0x20];
    sha256.extend_from_slice(&[7_u8; 32]);
    let mut raw_identity = vec![0x00, 0x20];
    raw_identity.extend_from_slice(&FAST_252.public);
    let mut secp256k1 = vec![0x00, 0x25, 0x08, 0x02, 0x12, 0x21, 0x02];
    secp256k1.extend_from_slice(&[9_u8; 32]);
    let mut ed25519_and_one = ed25519_peer_id_bytes(&FAST_252.public);
    ed25519_and_one[1] = 0x25;
    ed25519_and_one[5] = 0x21;
    ed25519_and_one.push(0);
    for bytes in [sha256, raw_identity, secp256k1, ed25519_and_one] {
        work_count::reset();
        assert_eq!(
            node_key_of(&peer(&bytes)),
            Err(PeerKeyRefusal::Length),
            "{bytes:02x?}"
        );
        assert_eq!(key_checks(), 0);
    }
}

#[test]
fn a_38_byte_peer_id_in_another_encoding_is_refused_before_any_point_work() {
    let key = FAST_252.public;
    // Key type 2 (secp256k1) in front of 32 bytes.
    let mut other_type = ed25519_peer_id_bytes(&key);
    other_type[3] = 0x02;
    // The two protobuf fields in the other order.
    let mut swapped = vec![0x00, 0x24, 0x12, 0x20];
    swapped.extend_from_slice(&key);
    swapped.extend_from_slice(&[0x08, 0x01]);
    // The SHA-256 multihash code with a 36-byte digest.
    let mut sha_code = ed25519_peer_id_bytes(&key);
    sha_code[0] = 0x12;
    for bytes in [other_type, swapped, sha_code] {
        assert_eq!(bytes.len(), PEER_ID_LEN);
        let Ok(peer_id) = PeerId::from_bytes(&bytes) else {
            continue; // libp2p refuses it itself: no connection can carry it
        };
        work_count::reset();
        assert_eq!(
            node_key_of(&peer_id),
            Err(PeerKeyRefusal::Encoding),
            "{bytes:02x?}"
        );
        assert_eq!(key_checks(), 0);
    }
}

#[test]
fn a_key_that_fails_the_point_check_is_the_refusal_of_the_key() {
    // The cases of the check itself are those of `pigeon_crypto::node_pow`;
    // this pins that the key of the `PeerId` reaches it.
    assert_eq!(
        node_key_of(&peer(&ed25519_peer_id_bytes(&ORDER_8_POINT))),
        Err(PeerKeyRefusal::Key(NodeKeyRefusal::SmallOrder))
    );
}
