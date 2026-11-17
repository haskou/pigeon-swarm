// SPDX-License-Identifier: AGPL-3.0-only
//! The set of offered keys and its strict decoder. The decoder is exercised
//! on bytes only (no database): the compare-and-swap and the transaction are
//! covered by `tests/it/own_records.rs` with a real `SQLCipher` file.

use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};

use super::{KEY_LEN, MAX_OFFERED_KEYS, OfferedKeys};
use crate::error::{OwnRecordError, StoreError};

fn key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// Keys in the byte order the encoder writes them.
fn sorted_keys(count: usize) -> Vec<DeviceAuthPublicKey> {
    let mut keys: Vec<_> = (0..count).map(|_| key()).collect();
    keys.sort_by_key(DeviceAuthPublicKey::serialize);
    keys
}

/// A record written by hand: format, count, then the given key bytes.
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
fn a_set_decodes_to_what_was_encoded() {
    let set = sorted_keys(3)
        .into_iter()
        .try_fold(OfferedKeys::new(), |set, key| set.with(key))
        .unwrap();
    assert_eq!(OfferedKeys::decode(&set.encode()).unwrap(), set);
    assert_eq!(set.len(), 3);
}

#[test]
fn the_empty_set_has_one_encoding_and_decodes() {
    assert_eq!(OfferedKeys::new().encode(), [1, 0, 0]);
    assert!(OfferedKeys::decode(&[1, 0, 0]).unwrap().is_empty());
}

#[test]
fn adding_a_key_twice_changes_nothing() {
    let one = key();
    let set = OfferedKeys::new().with(one).unwrap();
    assert_eq!(set.with(one).unwrap(), set);
}

#[test]
fn removing_a_key_leaves_the_others() {
    let [first, second] = <[_; 2]>::try_from(sorted_keys(2)).unwrap();
    let set = OfferedKeys::new()
        .with(first)
        .unwrap()
        .with(second)
        .unwrap();
    let without = set.without(&first);
    assert!(!without.contains(&first));
    assert!(without.contains(&second));
    assert_eq!(set.without_settled(|key| key == &second).len(), 1);
}

#[test]
fn a_set_over_the_cap_is_refused_and_nothing_is_dropped() {
    let mut set = OfferedKeys::new();
    for key in sorted_keys(MAX_OFFERED_KEYS) {
        set = set.with(key).unwrap();
    }
    assert_eq!(set.len(), MAX_OFFERED_KEYS);
    assert_eq!(
        set.with(key()),
        Err(StoreError::OwnRecord(OwnRecordError::OfferedKeysFull))
    );
}

#[test]
fn a_record_with_another_format_byte_is_refused() {
    let keys = sorted_keys(1);
    let bytes = [keys[0].serialize()];
    assert_eq!(
        OfferedKeys::decode(&record(2, 1, &bytes)),
        Err(StoreError::OwnRecord(OwnRecordError::OfferedKeysMalformed))
    );
    assert_eq!(
        OfferedKeys::decode(&record(0, 1, &bytes)),
        Err(StoreError::OwnRecord(OwnRecordError::OfferedKeysMalformed))
    );
}

#[test]
fn a_record_whose_count_and_bytes_disagree_is_refused() {
    let keys: Vec<_> = sorted_keys(2)
        .iter()
        .map(DeviceAuthPublicKey::serialize)
        .collect();
    let malformed = Err(StoreError::OwnRecord(OwnRecordError::OfferedKeysMalformed));
    assert_eq!(
        OfferedKeys::decode(&record(1, 2, &keys[..1])),
        malformed,
        "short"
    );
    assert_eq!(
        OfferedKeys::decode(&record(1, 1, &keys)),
        malformed,
        "trailing key"
    );
    let mut trailing = record(1, 2, &keys);
    trailing.push(0);
    assert_eq!(OfferedKeys::decode(&trailing), malformed, "trailing byte");
    assert_eq!(OfferedKeys::decode(&[]), malformed, "empty");
    assert_eq!(OfferedKeys::decode(&[1, 0]), malformed, "short header");
}

#[test]
fn a_count_over_the_cap_is_refused_before_any_key_is_read() {
    let over = u16::try_from(MAX_OFFERED_KEYS + 1).unwrap();
    assert_eq!(
        OfferedKeys::decode(&record(1, over, &[])),
        Err(StoreError::OwnRecord(OwnRecordError::OfferedKeysMalformed))
    );
    assert_eq!(
        OfferedKeys::decode(&record(1, u16::MAX, &[])),
        Err(StoreError::OwnRecord(OwnRecordError::OfferedKeysMalformed))
    );
}

/// A full-length, correctly ordered record holding `count` keys: every byte the
/// count announces is there, so only the cap can refuse it.
fn full_record(count: usize) -> Vec<u8> {
    let keys: Vec<_> = sorted_keys(count)
        .iter()
        .map(DeviceAuthPublicKey::serialize)
        .collect();
    record(1, u16::try_from(count).unwrap(), &keys)
}

#[test]
fn a_record_with_one_key_more_than_the_cap_is_refused_even_when_all_keys_are_present() {
    assert_eq!(
        OfferedKeys::decode(&full_record(MAX_OFFERED_KEYS + 1)),
        Err(StoreError::OwnRecord(OwnRecordError::OfferedKeysMalformed))
    );
}

#[test]
fn a_record_with_exactly_the_cap_of_keys_is_accepted() {
    let set = OfferedKeys::decode(&full_record(MAX_OFFERED_KEYS)).unwrap();
    assert_eq!(set.len(), MAX_OFFERED_KEYS);
}

#[test]
fn keys_out_of_order_or_repeated_are_refused() {
    let [first, second] = <[_; 2]>::try_from(sorted_keys(2)).unwrap();
    let (low, high) = (first.serialize(), second.serialize());
    let malformed = Err(StoreError::OwnRecord(OwnRecordError::OfferedKeysMalformed));
    assert_eq!(OfferedKeys::decode(&record(1, 2, &[high, low])), malformed);
    assert_eq!(OfferedKeys::decode(&record(1, 2, &[low, low])), malformed);
    assert!(OfferedKeys::decode(&record(1, 2, &[low, high])).is_ok());
}

#[test]
fn a_key_that_is_not_a_canonical_device_key_is_refused() {
    let good = key().serialize();
    let mut wrong_type = good;
    wrong_type[0] = 0x04;
    let mut zero_type = good;
    zero_type[0] = 0x00;
    let malformed = Err(StoreError::OwnRecord(OwnRecordError::OfferedKeysMalformed));
    assert_eq!(OfferedKeys::decode(&record(1, 1, &[wrong_type])), malformed);
    assert_eq!(OfferedKeys::decode(&record(1, 1, &[zero_type])), malformed);
    assert_eq!(
        OfferedKeys::decode(&record(1, 1, &[[0; KEY_LEN]])),
        malformed
    );
}
