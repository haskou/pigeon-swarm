// SPDX-License-Identifier: AGPL-3.0-only
//! The mark and its strict decoder, on bytes only. The join in a transaction
//! is covered by the SDK tests that commit real transitions
//! (`pigeon-sdk`, `profile::own_observation`).

use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};

use super::{KEY_LEN, MAX_ROTATION_KEYS, RotationMark};
use crate::error::{OwnDeviceError, StoreError};

fn key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

fn sorted_keys(count: usize) -> Vec<DeviceAuthPublicKey> {
    let mut keys: Vec<_> = (0..count).map(|_| key()).collect();
    keys.sort_by_key(DeviceAuthPublicKey::serialize);
    keys
}

fn mark_of(keys: &[DeviceAuthPublicKey]) -> RotationMark {
    RotationMark {
        keys: keys.iter().map(|key| (key.serialize(), *key)).collect(),
    }
}

fn record(format: u8, count: u16, keys: &[[u8; KEY_LEN]]) -> Vec<u8> {
    let mut out = vec![format];
    out.extend_from_slice(&count.to_be_bytes());
    for bytes in keys {
        out.extend_from_slice(bytes);
    }
    out
}

#[test]
fn the_stored_key_width_is_the_serialized_width_of_a_device_key() {
    assert_eq!(key().serialize().len(), KEY_LEN);
}

#[test]
fn a_mark_decodes_to_what_was_encoded() {
    let mark = mark_of(&sorted_keys(3));
    assert_eq!(RotationMark::decode(&mark.encode()).unwrap(), mark);
    assert_eq!(mark.len(), 3);
}

#[test]
fn an_empty_mark_is_never_a_stored_record() {
    assert_eq!(
        RotationMark::decode(&record(1, 0, &[])),
        Err(StoreError::OwnDevice(OwnDeviceError::RotationMarkMalformed))
    );
}

#[test]
fn another_format_byte_is_refused() {
    let keys = sorted_keys(1);
    assert_eq!(
        RotationMark::decode(&record(2, 1, &[keys[0].serialize()])),
        Err(StoreError::OwnDevice(OwnDeviceError::RotationMarkMalformed))
    );
}

#[test]
fn a_count_over_the_cap_is_refused_before_the_keys_are_read() {
    let over = u16::try_from(MAX_ROTATION_KEYS + 1).unwrap();
    assert_eq!(
        RotationMark::decode(&record(1, over, &[])),
        Err(StoreError::OwnDevice(OwnDeviceError::RotationMarkMalformed))
    );
}

#[test]
fn keys_out_of_order_or_repeated_are_refused() {
    let keys = sorted_keys(2);
    let descending = [keys[1].serialize(), keys[0].serialize()];
    let repeated = [keys[0].serialize(), keys[0].serialize()];
    for bytes in [descending, repeated] {
        assert_eq!(
            RotationMark::decode(&record(1, 2, &bytes)),
            Err(StoreError::OwnDevice(OwnDeviceError::RotationMarkMalformed))
        );
    }
}

#[test]
fn a_key_that_is_not_canonical_is_refused() {
    let mut bytes = sorted_keys(1)[0].serialize();
    bytes[0] = 0x04;
    assert_eq!(
        RotationMark::decode(&record(1, 1, &[bytes])),
        Err(StoreError::OwnDevice(OwnDeviceError::RotationMarkMalformed))
    );
}

#[test]
fn missing_and_trailing_bytes_are_refused() {
    let mark = mark_of(&sorted_keys(2));
    let mut short = mark.encode();
    short.pop();
    let mut long = mark.encode();
    long.push(0);
    for bytes in [short, long, vec![1]] {
        assert_eq!(
            RotationMark::decode(&bytes),
            Err(StoreError::OwnDevice(OwnDeviceError::RotationMarkMalformed))
        );
    }
}
