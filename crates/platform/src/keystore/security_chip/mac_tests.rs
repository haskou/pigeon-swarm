// SPDX-License-Identifier: AGPL-3.0-only
//! The source over the real security chip, with throwaway keys (`docs/dev.md`,
//! "The security chip on a Mac"). Ignored: they need Apple silicon with macOS
//! 26 or later. No key is written anywhere.
#![cfg(target_os = "macos")]

use super::*;
use crate::keystore::KeyLossReason;
use crate::keystore::hybrid::CIPHERTEXT_LEN;
use crate::keystore::hybrid::tests::check_of;

/// The P-256 generator, SEC1 uncompressed (SP 800-186 section 3.2.1.3): a point
/// that every P-256 key accepts.
const PEER: &str = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296\
                    4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

fn peer() -> [u8; PEER_POINT_LEN] {
    std::array::from_fn(|index| {
        u8::from_str_radix(&PEER[2 * index..2 * index + 2], 16).expect("hex")
    })
}

fn locator(key: &HybridKey) -> KeyLocator {
    let ciphertext = [7; CIPHERTEXT_LEN];
    HybridLocator::encode(&ciphertext, &key.ecdh_key_file, &key.kem_key_file, check_of)
        .expect("the key files fit a locator")
}

fn ask(
    source: &SecurityChipSource,
    locator: &KeyLocator,
) -> Result<(HalvesWritten, Vec<u8>), FactorSourceError> {
    let locator = HybridLocator::decode(locator, check_of)?;
    let mut out = RawOutput::with_length(2 * HALF_LEN).expect("a valid length");
    let written = source.hybrid_raw_output(&locator, &peer(), &mut out)?;
    Ok((written, out.bytes().to_vec()))
}

#[test]
#[ignore = "needs the security chip of a Mac"]
fn real_chip_is_present_and_a_new_key_answers_twice_without_presence() {
    let source = security_chip_source_ungated();
    assert_eq!(source.available(), Availability::Present);
    let key = source.create_hybrid().expect("two new keys");
    let locator = locator(&key);
    let (written, bytes) = ask(&source, &locator).expect("the keys answer");
    let whole = HalvesWritten {
        ecdh: HALF_LEN,
        kem: HALF_LEN,
    };
    assert_eq!(written, whole);
    let (_, again) = ask(&source, &locator).expect("the keys answer again");
    assert!(again == bytes, "two results of one key differ");
    assert_eq!(source.presence(&locator), Presence::NotEnforced);
    println!("chip-row: presence = {:?}", source.presence(&locator));
    println!("chip-row: remove = {:?}", source.remove(&locator));
}

/// The chip refuses the damaged ML-KEM file before the P-256 file is loaded, then
/// makes and uses fresh keys, then refuses it again. Only this file is damaged:
/// `CryptoKit` can end the program at a damaged P-256 file, which is why the
/// product checks a locator before it asks.
#[test]
#[ignore = "needs the security chip of a Mac"]
fn real_chip_with_a_damaged_ml_kem_key_file_says_the_key_is_lost() {
    let source = security_chip_source_ungated();
    let key = source.create_hybrid().expect("two new keys");
    let sound = locator(&key);
    let (_, right) = ask(&source, &sound).expect("the keys answer");
    let mut damaged = key;
    damaged.kem_key_file[523] ^= 1;
    let answer = ask(&source, &locator(&damaged));
    println!(
        "chip-row: damaged ML-KEM key file = {:?}",
        answer.as_ref().err()
    );
    let lost = FactorSourceError::KeyLost(KeyLossReason::KeyRejected);
    assert_eq!(answer.err(), Some(lost));
    let (_, again) = ask(&source, &sound).expect("the keys still answer");
    assert!(again == right, "two results of one key differ");
}
