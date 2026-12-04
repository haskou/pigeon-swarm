// SPDX-License-Identifier: AGPL-3.0-only
//! The conversions of the public device key and its fingerprint: a lower value
//! round-trips, a refused encoding stays refused with the cause of the lower
//! error, and the text is the lower text.

use super::*;
use crate::error::IdentityKeyCause;

fn lower_key() -> CryptoDeviceAuthPublicKey {
    CryptoDeviceAuthPublicKey::stand_in().unwrap()
}

#[test]
fn a_device_key_of_the_lower_crate_comes_back_unchanged() {
    let lower = lower_key();
    let key = DeviceAuthPublicKey::from_crypto(lower);
    assert_eq!(key.to_crypto(), lower);
    assert_eq!(key.as_crypto(), &lower);
    assert_eq!(key.serialize(), lower.serialize());
    assert_eq!(
        DeviceAuthPublicKey::from_serialized(&lower.serialize()).unwrap(),
        key
    );
}

#[test]
fn a_device_key_prints_as_the_lower_key() {
    let lower = lower_key();
    let printed = format!("{:?}", DeviceAuthPublicKey::from_crypto(lower));
    assert_ne!(printed, "");
    assert_eq!(printed, format!("{lower:?}"));
}

#[test]
fn bytes_the_lower_crate_refuses_as_a_device_key_are_refused_with_the_same_cause() {
    let mut off_curve = lower_key().serialize();
    off_curve[0] = 0x00;
    for bytes in [vec![], vec![0x05; 32], vec![0x05; 34], off_curve.to_vec()] {
        assert_eq!(
            DeviceAuthPublicKey::from_serialized(&bytes).unwrap_err(),
            IdentityKeyCause(CryptoDeviceAuthPublicKey::from_serialized(&bytes).unwrap_err())
        );
    }
}

#[test]
fn the_serialized_length_is_the_one_the_lower_crate_writes() {
    assert_eq!(lower_key().serialize().len(), DEVICE_KEY_BYTES);
}

#[test]
fn a_fingerprint_prints_as_the_lower_fingerprint() {
    let lower = lower_key();
    let key = DeviceAuthPublicKey::from_crypto(lower);
    let fingerprint = DeviceFingerprint::of(&key);
    let expected = CryptoDeviceFingerprint::of(&lower);
    assert_eq!(fingerprint.to_string(), expected.to_string());
    assert_eq!(format!("{fingerprint:?}"), format!("{expected:?}"));
}
