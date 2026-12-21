// SPDX-License-Identifier: AGPL-3.0-only
//! The fixture identities of `common::fixture` against the product: each pair
//! of sealed files opens under the test operator key into the recorded `PeerId`,
//! and each proof is what its name says for that key, so a process test that
//! starts from a copy meets the proof states it expects.

use pigeon_crypto::node_keys::{NodeInstance, OperatorKey, open_identity_seed, open_node_secret};
use pigeon_crypto::node_pow::{PowDifficulty, ProofRefusal, solve_node_proof, verify_node_proof};
use pigeon_node::identity::NodeKeypair;
use pigeon_node_charter::NodeCharter;
use pigeon_platform::locked_memory::LockedBytes;

use crate::common::{
    OPERATOR_KEY_BYTES,
    fixture::{Fixture, FixtureDir},
};

use crate::common::fixture::node_identities::{self, ALL, FastIdentity, IdentityData};

fn both() -> [(Fixture, &'static FastIdentity); 2] {
    [
        (Fixture::A, &node_identities::A),
        (Fixture::B, &node_identities::B),
    ]
}

fn opened_data(identity: &IdentityData) -> NodeKeypair {
    let charter = NodeCharter::mint();
    let mut block = LockedBytes::<32>::zeroed();
    block.bytes_mut().copy_from_slice(&OPERATOR_KEY_BYTES);
    let key = OperatorKey::from_file_block(&charter, block).unwrap();
    let instance = NodeInstance::Public;
    let secret = open_node_secret(&charter, &key, &instance, &identity.node_secret()).unwrap();
    let seed = open_identity_seed(&charter, &key, &instance, &identity.identity()).unwrap();
    drop(secret);
    NodeKeypair::from_identity_seed(seed).unwrap()
}

fn difficulty(bits: u8) -> PowDifficulty {
    PowDifficulty::new(bits).unwrap()
}

#[test]
fn each_identity_opens_under_the_test_operator_key_into_its_peer_id() {
    let mut peers = Vec::new();
    for identity in ALL {
        let keypair = opened_data(identity);
        assert_eq!(keypair.peer_id().to_string(), identity.peer_id);
        peers.push(keypair.peer_id());
    }
    peers.sort();
    peers.dedup();
    assert_eq!(peers.len(), ALL.len(), "two identities share a PeerId");
}

#[test]
fn the_floor_proof_of_every_identity_verifies_at_the_floor() {
    for identity in ALL {
        let key = opened_data(identity).public_bytes();
        assert!(verify_node_proof(&key, &identity.floor_proof(), PowDifficulty::FLOOR).is_ok());
    }
}

#[test]
fn a_fixture_directory_holds_the_sealed_files_and_the_peer_id_of_its_identity() {
    for (fixture, identity) in both() {
        let files = FixtureDir::copy(fixture).sealed_files();
        assert_eq!(
            files[0],
            (
                "node-secret.public.v1".to_owned(),
                identity.keys.node_secret()
            )
        );
        assert_eq!(
            files[1],
            ("identity.public.v1".to_owned(), identity.keys.identity())
        );
        assert_eq!(fixture.peer_id().to_string(), identity.keys.peer_id);
        assert_eq!(fixture.floor_proof(), identity.keys.floor_proof());
    }
}

#[test]
fn the_floor_proof_of_a_fast_identity_is_the_least_floor_nonce_and_a_29_bit_proof() {
    for (fixture, identity) in both() {
        let key = opened_data(&identity.keys).public_bytes();
        let found = solve_node_proof(&key, PowDifficulty::FLOOR).unwrap();
        assert_eq!(found.to_bytes(), fixture.floor_proof());
        assert!(verify_node_proof(&key, &fixture.floor_proof(), difficulty(29)).is_ok());
    }
}

#[test]
fn the_exact_28_proof_verifies_at_the_floor_and_not_at_29() {
    for (fixture, identity) in both() {
        let key = opened_data(&identity.keys).public_bytes();
        let exact = fixture.exact_28_proof();
        assert!(verify_node_proof(&key, &exact, PowDifficulty::FLOOR).is_ok());
        assert_eq!(
            verify_node_proof(&key, &exact, difficulty(29)),
            Err(ProofRefusal::BelowDifficulty)
        );
        assert_ne!(exact, fixture.floor_proof());
    }
}

#[test]
fn the_below_floor_proof_does_not_verify_at_the_floor() {
    for (fixture, identity) in both() {
        let key = opened_data(&identity.keys).public_bytes();
        assert_eq!(
            verify_node_proof(&key, &fixture.below_floor_proof(), PowDifficulty::FLOOR),
            Err(ProofRefusal::BelowDifficulty)
        );
    }
}
