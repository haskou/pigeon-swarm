// SPDX-License-Identifier: AGPL-3.0-only
//! The gates of both kinds of instance for the other end of a path, and which
//! connections carry paths.

use libp2p::PeerId;
use pigeon_crypto::node_pow::PowDifficulty;
use pigeon_net::forwarding::{
    PathJudge as _,
    PathNetwork::{Private, Public},
};

use super::super::{PrivateEnds, PublicEnds, offers_paths};
use crate::{
    connection_gate::ConnectionPath::{Direct, Relayed},
    identity::proof::test_vectors::{FAST_252, ORDER_8_POINT, ed25519_peer_id_bytes},
    node_proof::class::ConnectionClass::{Client, Closed, Node, NodePending, Undecided},
};

const PUBLIC: PublicEnds = PublicEnds {
    accepted: PowDifficulty::FLOOR,
};

/// Peers whose handshake proves nothing: a key of small order, one that is no
/// canonical point, and one that is no Ed25519 key.
fn without_a_key() -> [PeerId; 3] {
    let of = |key: &[u8; 32]| {
        PeerId::from_bytes(&ed25519_peer_id_bytes(key)).expect("libp2p takes the bytes")
    };
    [of(&ORDER_8_POINT), of(&[0xff; 32]), PeerId::random()]
}

#[test]
fn each_network_refuses_a_key_that_proves_nothing() {
    let honest = FAST_252.peer_id();
    assert!(PUBLIC.admits_key(&honest) && PrivateEnds.admits_key(&honest));
    for peer in without_a_key() {
        assert!(!PUBLIC.admits_key(&peer), "public: {peer}");
        assert!(!PrivateEnds.admits_key(&peer), "private: {peer}");
    }
}

#[test]
fn the_other_end_of_a_public_path_needs_the_proof_of_its_own_key() {
    let (peer, proof) = (FAST_252.peer_id(), FAST_252.floor_proof());
    assert!(PUBLIC.admits(&peer, Some(&proof)));
    assert!(!PUBLIC.admits(&peer, None));
    assert!(!PUBLIC.admits(&super::peer(9), Some(&proof)), "another key");
    let mut changed = proof;
    changed[8] ^= 1;
    assert!(!PUBLIC.admits(&peer, Some(&changed)));
}

/// The forwarder checked the same proof with its own difficulty. The target asks
/// its own gate and takes no word for it.
#[test]
fn a_target_with_a_higher_difficulty_refuses_a_requester_that_the_forwarder_admits() {
    let (peer, proof) = (FAST_252.peer_id(), FAST_252.floor_proof());
    let strict = PublicEnds {
        accepted: PowDifficulty::CEILING,
    };
    assert!(PUBLIC.admits(&peer, Some(&proof)));
    assert!(!strict.admits(&peer, Some(&proof)));
}

#[test]
fn the_other_end_of_a_private_path_sends_no_proof() {
    let (peer, proof) = (FAST_252.peer_id(), FAST_252.floor_proof());
    assert!(PrivateEnds.admits(&peer, None));
    assert!(!PrivateEnds.admits(&peer, Some(&proof)));
}

#[test]
fn a_direct_connection_of_a_node_carries_paths_and_no_other_one() {
    let classes = [Undecided, NodePending, Node, Client, Closed].map(Some);
    let carries = |path| classes.map(|class| offers_paths(Public, path, class));
    assert_eq!(carries(Direct), [false, false, true, false, false]);
    assert_eq!(carries(Relayed), [false; 5]);
    assert!(!offers_paths(Public, Direct, None));

    assert!(offers_paths(Private, Direct, None));
    assert!(!offers_paths(Private, Relayed, None));
}
