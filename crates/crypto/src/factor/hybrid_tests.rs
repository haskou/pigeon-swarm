// SPDX-License-Identifier: AGPL-3.0-only
//! `derive_factor` of the hybrid kind against `factor_hybrid_kat.txt`: the
//! software chip holds the P-256 scalar and the ML-KEM-1024 key of the vectors
//! and computes both results, so a wrong peer point, ciphertext, order, label or
//! binding gives another factor.

use pigeon_keys::kem::ML_KEM_1024_KEY_TYPE;
use pigeon_platform::keystore::{FactorKind, KeyLossReason, TemporaryReason};

use super::test_chip::{HYBRID, Parts, TestChip};
use super::*;
use crate::factor_construction::peer_point;

const NAME: &str = "macos-se-hybrid";
const VECTORS: &str = include_str!("../../tests/vectors/factor_hybrid_kat.txt");

/// The text of `key`, exactly once in the file.
fn row(key: &str) -> &'static str {
    let prefix = format!("{key} = ");
    let mut rows = VECTORS
        .lines()
        .filter_map(|line| line.strip_prefix(&prefix));
    let value = rows.next().unwrap_or_else(|| panic!("no row {key}"));
    assert!(rows.next().is_none(), "row {key} twice");
    value
}

fn vector(key: &str) -> Vec<u8> {
    let value = row(key);
    (0..value.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&value[at..at + 2], 16).expect("hex"))
        .collect()
}

/// The locator of the key of the vectors.
fn parts() -> Parts {
    let mut kem_key_file = vec![ML_KEM_1024_KEY_TYPE];
    kem_key_file.extend_from_slice(&vector("kem.secret_key"));
    Parts {
        ciphertext: vector("kem.ciphertext"),
        ecdh_key_file: vector("device_scalar"),
        kem_key_file,
    }
}

fn factor_of(parts: &Parts) -> Vec<u8> {
    let factor = derive_factor(&TestChip::good(), &parts.locator()).expect("derives");
    factor.test_bytes().to_vec()
}

#[test]
fn the_two_real_results_give_the_factor_of_the_vectors() {
    let chip = TestChip::good();
    let factor = derive_factor(&chip, &parts().locator()).expect("derives");
    assert_eq!(
        factor.test_bytes().to_vec(),
        vector(&format!("{NAME}.factor"))
    );
    assert_eq!(chip.calls(), (0, 1), "one result, no key made");
}

/// The peer point the chip gets is the one of the kind's own DST.
#[test]
fn the_chip_gets_the_peer_point_of_the_kind() {
    let expected = vector(&format!("{NAME}.peer_pub"));
    let dst = row(&format!("{NAME}.peer_dst")).as_bytes();
    assert_eq!(peer_point(dst).expect("hash_to_curve").to_vec(), expected);
    let chip = TestChip::good();
    derive_factor(&chip, &parts().locator()).expect("derives");
    assert_eq!(chip.last_peer(), Some(expected));
}

/// Real implicit rejection: the chip reports no error for a changed
/// ciphertext, and the factor is another one.
#[test]
fn a_changed_ciphertext_gives_the_rejection_factor_of_the_vectors() {
    for at in [0, 1567] {
        let mut changed = parts();
        changed.ciphertext[at] ^= 1;
        assert_eq!(factor_of(&changed), vector(&format!("changed_{at}.factor")));
    }
}

/// A locator that is not whole is refused before the chip is asked.
#[test]
fn a_malformed_locator_is_key_loss_before_the_chip_is_asked() {
    assert_eq!(factor_of(&parts()), vector(&format!("{NAME}.factor")));
    let whole = parts().locator().bytes().to_vec();
    for bytes in [
        Vec::new(),
        whole[..whole.len() - 1].to_vec(),
        [whole.as_slice(), &[0]].concat(),
    ] {
        let chip = TestChip::good();
        let error = derive_factor(&chip, &KeyLocator::new(bytes)).err();
        assert_eq!(
            error,
            Some(FactorError::KeyLost(KeyLossReason::KeyRejected))
        );
        assert_eq!(chip.calls(), (0, 0));
    }
}

/// A chip is asked neither for a wrap of another kind nor when it is of
/// another kind itself.
#[test]
fn a_chip_and_a_wrap_of_different_kinds_never_meet() {
    let locator = parts().locator();
    assert!(derive_factor_of_kind(&TestChip::good(), &locator, HYBRID).is_ok());
    for (chip_kind, expected) in [
        (HYBRID, FactorKind::WindowsTpm),
        (FactorKind::WindowsTpm, HYBRID),
    ] {
        let chip = TestChip::good().of_kind(chip_kind);
        let error = derive_factor_of_kind(&chip, &locator, expected).err();
        let wrong = FactorError::Temporary(TemporaryReason::WrongAdapter);
        assert_eq!(error, Some(wrong), "{chip_kind:?} for {expected:?}");
        assert_eq!(chip.calls(), (0, 0));
    }
}
