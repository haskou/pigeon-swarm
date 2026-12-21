// SPDX-License-Identifier: AGPL-3.0-only
//! Start step 7 against a real locked data directory (ADR 0031 section 5.3
//! rule 9; ADR 0034 sections 2.6 and 2.7). Every grind is a real grind of the
//! product grinder: the fast keys of `test_vectors` have a small least nonce,
//! so it takes well under a second. Shapes that a generated mutant does not
//! reach: the target is the larger of accepted and own; the stored proof is
//! checked at the target, not at the floor; the file is written only after the
//! proof verifies, and a file that cannot be read is never replaced.

use std::{
    fs,
    os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _, symlink},
    path::PathBuf,
    process::Command,
    sync::mpsc,
    time::Duration,
};

use pigeon_crypto::node_pow::{NodeKeyRefusal, OWN_DIFFICULTY, PowDifficulty, SolveRefusal};
use pigeon_platform::{
    data_dir::{DataDirLock, prepare_locked, private_tempdir},
    key_files::replace_node_proof,
};

use super::test_vectors::{
    FAST_34, FAST_34_EXACT_28_NONCE, FAST_77, FAST_153, FAST_252, IDENTITY_POINT, proof,
};
use super::*;

const PROOF_FILE: &str = "node-proof.public.v1";

struct Place {
    directory: tempfile::TempDir,
    lock: DataDirLock,
}

impl Place {
    fn new() -> Self {
        let directory = private_tempdir().unwrap();
        let (_, lock) = prepare_locked(&directory.path().join("data")).unwrap();
        Self { directory, lock }
    }

    fn proof_path(&self) -> PathBuf {
        self.directory.path().join("data").join(PROOF_FILE)
    }

    fn store(&mut self, bytes: [u8; 9]) {
        replace_node_proof(self.lock.proof_target(), &bytes).unwrap();
    }

    fn stored(&self) -> Vec<u8> {
        fs::read(self.proof_path()).unwrap()
    }

    /// The inode and the modification time, nanoseconds included.
    fn stamp(&self) -> (u64, i64, i64) {
        let meta = fs::symlink_metadata(self.proof_path()).unwrap();
        (meta.ino(), meta.mtime(), meta.mtime_nsec())
    }
}

fn difficulty(bits: u8) -> PowDifficulty {
    PowDifficulty::new(bits).unwrap()
}

#[test]
fn the_grind_target_is_the_larger_of_accepted_and_own() {
    assert_eq!(
        grind_target(PowDifficulty::FLOOR, OWN_DIFFICULTY),
        PowDifficulty::FLOOR
    );
    assert_eq!(grind_target(difficulty(30), difficulty(28)), difficulty(30));
    assert_eq!(grind_target(difficulty(28), difficulty(29)), difficulty(29));
    assert_eq!(grind_target(difficulty(40), difficulty(29)), difficulty(40));
}

#[test]
fn an_absent_proof_is_ground_for_the_key_and_stored_as_nine_bytes() {
    let mut place = Place::new();
    let own = ensure_proof(&mut place.lock, &FAST_252.public, PowDifficulty::FLOOR);
    assert!(own.is_ok(), "{own:?}");
    let own = own.unwrap();
    assert_eq!(own.origin(), ProofOrigin::Ground);
    assert_eq!(own.proof().to_bytes(), FAST_252.floor_proof());
    assert_eq!(place.stored(), FAST_252.floor_proof().to_vec());
    let mode = fs::symlink_metadata(place.proof_path()).unwrap().mode();
    assert_eq!(
        mode & 0o077,
        0,
        "the proof file is open to others: {mode:o}"
    );
}

#[test]
fn a_stored_proof_that_verifies_at_the_target_is_used_and_not_written() {
    let mut place = Place::new();
    place.store(FAST_252.floor_proof());
    let before = place.stamp();
    let own = ensure_proof(&mut place.lock, &FAST_252.public, PowDifficulty::FLOOR);
    assert!(own.is_ok(), "{own:?}");
    let own = own.unwrap();
    assert_eq!(own.origin(), ProofOrigin::Stored);
    assert_eq!(own.proof().to_bytes(), FAST_252.floor_proof());
    assert_eq!(
        place.stamp(),
        before,
        "a valid proof file must not be rewritten"
    );
}

#[test]
fn a_stored_proof_below_the_floor_is_replaced_by_a_floor_proof_of_the_same_key() {
    let mut place = Place::new();
    place.store(FAST_252.below_floor_proof());
    let own = ensure_proof(&mut place.lock, &FAST_252.public, PowDifficulty::FLOOR);
    assert!(own.is_ok(), "{own:?}");
    assert_eq!(own.unwrap().origin(), ProofOrigin::Ground);
    assert_eq!(place.stored(), FAST_252.floor_proof().to_vec());
}

#[test]
fn a_stored_floor_proof_is_ground_again_when_the_target_is_above_it() {
    // OWN_DIFFICULTY raised above the floor in a release (ADR 0034 section 2.7):
    // the stored proof of key i=34 has exactly 28 zero bits (valid at the
    // floor) and the target is 29. The least 29-bit nonce of i=34 is its least
    // floor nonce 1 817 963 (29 bits), so the regrind is cheap and known.
    let mut place = Place::new();
    let exact_28 = proof(0x01, FAST_34_EXACT_28_NONCE);
    place.store(exact_28);
    let own = ensure_proof(&mut place.lock, &FAST_34.public, difficulty(29));
    assert!(own.is_ok(), "{own:?}");
    assert_eq!(own.unwrap().origin(), ProofOrigin::Ground);
    assert_eq!(place.stored(), FAST_34.floor_proof().to_vec());
    // Control: the same stored proof is kept at the floor.
    let mut floor = Place::new();
    floor.store(exact_28);
    let kept = ensure_proof(&mut floor.lock, &FAST_34.public, PowDifficulty::FLOOR);
    assert!(kept.is_ok_and(|own| own.origin() == ProofOrigin::Stored));
}

#[test]
fn a_stored_29_bit_proof_is_used_at_target_29() {
    let mut place = Place::new();
    place.store(FAST_34.floor_proof());
    let own = ensure_proof(&mut place.lock, &FAST_34.public, difficulty(29));
    assert!(own.is_ok(), "{own:?}");
    assert_eq!(own.unwrap().origin(), ProofOrigin::Stored);
}

#[test]
fn a_stored_proof_of_another_key_is_replaced() {
    let mut place = Place::new();
    place.store(FAST_153.floor_proof());
    let own = ensure_proof(&mut place.lock, &FAST_252.public, PowDifficulty::FLOOR);
    assert!(own.is_ok(), "{own:?}");
    assert_eq!(own.unwrap().origin(), ProofOrigin::Ground);
    assert_eq!(place.stored(), FAST_252.floor_proof().to_vec());
}

#[test]
fn a_proof_file_of_another_length_or_version_is_replaced() {
    let mut long = FAST_252.floor_proof().to_vec();
    long.push(0);
    let mut other_version = FAST_252.floor_proof().to_vec();
    other_version[0] = 0x02;
    for content in [
        Vec::new(),
        FAST_252.floor_proof()[..8].to_vec(),
        long,
        vec![0x01; 4096],
        other_version,
    ] {
        let mut place = Place::new();
        fs::write(place.proof_path(), &content).unwrap();
        fs::set_permissions(place.proof_path(), fs::Permissions::from_mode(0o600)).unwrap();
        let own = ensure_proof(&mut place.lock, &FAST_252.public, PowDifficulty::FLOOR);
        assert!(own.is_ok(), "{} bytes: {own:?}", content.len());
        assert_eq!(own.unwrap().origin(), ProofOrigin::Ground);
        assert_eq!(place.stored(), FAST_252.floor_proof().to_vec());
    }
}

#[test]
fn a_proof_file_that_is_a_symbolic_link_refuses_the_start_and_stays() {
    let mut place = Place::new();
    let elsewhere = place.directory.path().join("elsewhere");
    fs::write(&elsewhere, FAST_252.floor_proof()).unwrap();
    symlink(&elsewhere, place.proof_path()).unwrap();
    let own = ensure_proof(&mut place.lock, &FAST_252.public, PowDifficulty::FLOOR);
    assert!(matches!(own, Err(ProofFileError::Read(_))), "{own:?}");
    assert!(
        fs::symlink_metadata(place.proof_path())
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[test]
fn a_proof_file_open_to_others_refuses_the_start() {
    let mut place = Place::new();
    place.store(FAST_252.floor_proof());
    fs::set_permissions(place.proof_path(), fs::Permissions::from_mode(0o644)).unwrap();
    let own = ensure_proof(&mut place.lock, &FAST_252.public, PowDifficulty::FLOOR);
    assert!(matches!(own, Err(ProofFileError::Read(_))), "{own:?}");
}

#[test]
fn a_proof_file_with_a_second_name_refuses_the_start_and_stays() {
    let mut place = Place::new();
    place.store(FAST_252.below_floor_proof());
    let second = place.directory.path().join("second-name");
    fs::hard_link(place.proof_path(), &second).unwrap();
    let own = ensure_proof(&mut place.lock, &FAST_252.public, PowDifficulty::FLOOR);
    assert!(matches!(own, Err(ProofFileError::Read(_))), "{own:?}");
    assert_eq!(place.stored(), FAST_252.below_floor_proof().to_vec());
    assert_eq!(fs::metadata(&second).unwrap().nlink(), 2);
}

#[test]
fn a_directory_at_the_proof_path_refuses_the_start_and_stays() {
    let mut place = Place::new();
    fs::create_dir(place.proof_path()).unwrap();
    let own = ensure_proof(&mut place.lock, &FAST_252.public, PowDifficulty::FLOOR);
    assert!(matches!(own, Err(ProofFileError::Read(_))), "{own:?}");
    assert!(fs::symlink_metadata(place.proof_path()).unwrap().is_dir());
}

#[test]
fn a_pipe_at_the_proof_path_refuses_the_start_without_blocking() {
    let place = Place::new();
    let made = Command::new("mkfifo")
        .arg(place.proof_path())
        .status()
        .unwrap();
    assert!(made.success());
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut place = place;
        let own = ensure_proof(&mut place.lock, &FAST_252.public, PowDifficulty::FLOOR);
        let is_pipe = fs::symlink_metadata(place.proof_path())
            .unwrap()
            .file_type()
            .is_fifo();
        let _ = sender.send((matches!(own, Err(ProofFileError::Read(_))), is_pipe));
    });
    let (refused, still_a_pipe) = receiver
        .recv_timeout(Duration::from_secs(10))
        .expect("step 7 waited on a pipe at the proof path");
    assert!(refused, "a pipe at the proof path must refuse the start");
    assert!(still_a_pipe, "the pipe was replaced");
}

#[test]
fn a_key_that_is_not_a_node_key_writes_no_file() {
    let mut place = Place::new();
    let own = ensure_proof(&mut place.lock, &IDENTITY_POINT, PowDifficulty::FLOOR);
    assert!(
        matches!(
            own,
            Err(ProofFileError::Key(SolveRefusal::Key(
                NodeKeyRefusal::SmallOrder
            )))
        ),
        "{own:?}"
    );
    assert!(!place.proof_path().exists());
}

#[test]
fn a_regrind_for_a_fast_key_of_77_keeps_the_floor_nonce() {
    // The least floor nonce of i = 77 is above 2^20: the grinder crosses many
    // inner rounds and still returns the least nonce.
    let mut place = Place::new();
    let own = ensure_proof(&mut place.lock, &FAST_77.public, PowDifficulty::FLOOR);
    assert!(own.is_ok(), "{own:?}");
    assert_eq!(place.stored(), FAST_77.floor_proof().to_vec());
}
