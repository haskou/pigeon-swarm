// SPDX-License-Identifier: AGPL-3.0-only
//! Start step 7 in the real `pigeon-node` process (ADR 0031 section 5.3 rules
//! 2 and 9; ADR 0034 sections 2.6 and 2.7). The data directory is a copy of
//! the fixture identity A: its sealed node secret and identity under the
//! operator key of the test processes, and its proof file. Fixture A is chosen
//! so that a real grind of its key is short: its least nonce at the floor is
//! below 2^22 and has at least 29 zero bits, and its exact-28 proof is a nonce
//! whose digest has exactly 28 zero bits (valid at the floor, below 29).
//! Shapes that a generated mutant does not reach: the bounds of the accepted
//! difficulty and of the deadline; the stored proof is checked at the target;
//! the proof is stored before the node listens, and a regrind never touches
//! the key files.

use std::{fs, os::unix::fs::MetadataExt as _, path::Path};

use pigeon_crypto::node_pow::{PowDifficulty, verify_node_proof};

use crate::common::{
    NodeProcess,
    fixture::{Fixture, FixtureDir},
    peer_of,
};

const PROOF_FILE: &str = "node-proof.public.v1";
const LISTEN: &[&str] = &["--listen", "/ip4/127.0.0.1/tcp/0"];

fn stamp(path: &Path) -> (u64, i64, i64, Vec<u8>) {
    let meta = fs::symlink_metadata(path).unwrap();
    (
        meta.ino(),
        meta.mtime(),
        meta.mtime_nsec(),
        fs::read(path).unwrap(),
    )
}

/// The 32 key bytes of an Ed25519 node `PeerId` (the last 32 of its 38 bytes).
fn key_of(peer: &libp2p::PeerId) -> [u8; 32] {
    let bytes = peer.to_bytes();
    assert_eq!(bytes.len(), 38);
    bytes[6..].try_into().unwrap()
}

fn difficulty(bits: u8) -> PowDifficulty {
    PowDifficulty::new(bits).unwrap()
}

#[test]
fn the_proof_is_stored_at_the_first_start_and_reused_after_a_restart() {
    let dir = FixtureDir::copy(Fixture::A).without_proof();
    let proof_path = dir.data().join(PROOF_FILE);
    let first = NodeProcess::spawn_in(&dir, LISTEN);
    let peer = peer_of(&first.listen_addr("/tcp/"));
    assert_eq!(peer, Fixture::A.peer_id());
    let stored = fs::read(&proof_path).expect("the start stored no proof");
    assert_eq!(stored.len(), 9);
    assert!(verify_node_proof(&key_of(&peer), &stored, PowDifficulty::FLOOR).is_ok());
    drop(first);
    let before = stamp(&proof_path);
    let second = NodeProcess::spawn_in(&dir, LISTEN);
    assert_eq!(peer_of(&second.listen_addr("/tcp/")), peer);
    assert_eq!(
        stamp(&proof_path),
        before,
        "a valid stored proof was written again"
    );
}

#[test]
fn a_stored_proof_below_the_floor_is_replaced_and_the_peer_id_kept() {
    let dir = FixtureDir::copy(Fixture::A).with_proof(Fixture::A.below_floor_proof());
    let sealed_before: Vec<(String, Vec<u8>)> = dir.sealed_files();
    let node = NodeProcess::spawn_in(&dir, LISTEN);
    let peer = peer_of(&node.listen_addr("/tcp/"));
    assert_eq!(peer, Fixture::A.peer_id(), "a regrind changed the PeerId");
    let stored = fs::read(dir.data().join(PROOF_FILE)).unwrap();
    assert!(verify_node_proof(&key_of(&peer), &stored, PowDifficulty::FLOOR).is_ok());
    assert_eq!(dir.sealed_files(), sealed_before, "a key file changed");
}

#[test]
fn a_floor_proof_is_ground_again_at_an_accepted_29_and_the_peer_id_kept() {
    let exact_28 = Fixture::A.exact_28_proof();
    let key = key_of(&Fixture::A.peer_id());
    assert!(verify_node_proof(&key, &exact_28, PowDifficulty::FLOOR).is_ok());
    assert!(verify_node_proof(&key, &exact_28, difficulty(29)).is_err());
    let dir = FixtureDir::copy(Fixture::A).with_proof(exact_28);
    let sealed_before = dir.sealed_files();
    let node = NodeProcess::spawn_in(
        &dir,
        &[LISTEN, &["--accepted-pow-difficulty", "29"]].concat(),
    );
    let peer = peer_of(&node.listen_addr("/tcp/"));
    assert_eq!(peer, Fixture::A.peer_id(), "a regrind changed the PeerId");
    let stored = fs::read(dir.data().join(PROOF_FILE)).unwrap();
    assert!(
        verify_node_proof(&key, &stored, difficulty(29)).is_ok(),
        "the node kept a proof below its target of 29 bits"
    );
    assert_eq!(dir.sealed_files(), sealed_before, "a key file changed");
}

#[test]
fn the_node_listens_only_after_its_proof_is_stored() {
    let dir = FixtureDir::copy(Fixture::A).without_proof();
    let node = NodeProcess::spawn_in(&dir, LISTEN);
    let peer = peer_of(&node.listen_addr("/tcp/"));
    // Read at the moment the LISTEN line is seen: the proof is already there.
    let stored = fs::read(dir.data().join(PROOF_FILE)).unwrap_or_default();
    assert_eq!(
        stored.len(),
        9,
        "the node listened before its proof was stored"
    );
    assert!(
        verify_node_proof(&key_of(&peer), &stored, PowDifficulty::FLOOR).is_ok(),
        "the node listened before its proof was stored"
    );
}

#[test]
fn an_accepted_difficulty_out_of_range_refuses_the_start_before_any_file() {
    for bits in ["0", "27", "41"] {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let refusal = NodeProcess::refused_start(
            &data,
            &[
                "--listen",
                "/ip4/127.0.0.1/tcp/0",
                "--accepted-pow-difficulty",
                bits,
            ],
        );
        assert!(
            refusal.contains("--accepted-pow-difficulty must be 28 to 40"),
            "{bits}: {refusal}"
        );
        assert!(
            !data.exists(),
            "{bits}: the refused start made a data directory"
        );
    }
}

#[test]
fn a_proof_deadline_out_of_range_refuses_the_start() {
    for secs in ["0", "31"] {
        let dir = tempfile::tempdir().unwrap();
        let refusal = NodeProcess::refused_start(
            &dir.path().join("data"),
            &[
                "--listen",
                "/ip4/127.0.0.1/tcp/0",
                "--proof-deadline-secs",
                secs,
            ],
        );
        assert!(
            refusal.contains("--proof-deadline-secs must be 1 to 30"),
            "{secs}: {refusal}"
        );
    }
}
