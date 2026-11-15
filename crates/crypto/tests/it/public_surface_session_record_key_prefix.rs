// SPDX-License-Identifier: AGPL-3.0-only
//! Card PS-920 (ADR 0011 section 2.6, merge list, point 6.5, cases A1 to A3 of the `PS-348`
//! holder): [`SessionRecordKeyPrefix`] names every session row of one device key
//! and nothing else. Real keys and real verified device lists; the compile-fail
//! half (A4) is `tests/ui/fail/session_record_key_prefix_*.rs`.
//!
//! The same key can hold rows under two device ids, because the join of two
//! lists keeps the lowest id per key, so a delete of one exact address misses the
//! other row.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::device_list::{DeviceSet, RemoteDevice, VerifiedDeviceList};
use pigeon_crypto::mothers;
use pigeon_crypto::seed::Seed;
use pigeon_crypto::session::record::{SessionRecordAddress, SessionRecordKeyPrefix};

/// The test mothers of accounts A and B (PS-1227).
const SEED_A: &[u8; 64] = mothers::provisioning_a();
const SEED_B: &[u8; 64] = mothers::provisioning_b();

/// Device ids a key can hold: both ends of the range, and one id that does not
/// start with the digit of the others, so a prefix that kept `1` of an id cannot
/// pass by matching 1, 12 and 127 alone.
const DEVICE_IDS: [u8; 4] = [1, 2, 12, 127];

/// The account of `seed`: both identity keys through the product signer
/// (spec section 3.13.7).
fn account_of(seed: &[u8; 64]) -> AccountId {
    let seed = Seed::from_provisioning(seed).unwrap();
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    *RecordSigner::new(&identity, &identity_pq)
        .unwrap()
        .keys()
        .account_id()
}

fn fresh_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// `key` as the device `id` of the account of `seed`, read from a real verified
/// `DeviceList`. A list holds a key once, so each id has its own list.
fn device(seed: &[u8; 64], id: u8, key: DeviceAuthPublicKey) -> RemoteDevice {
    let seed = Seed::from_provisioning(seed).unwrap();
    let identity = seed.identity().unwrap();
    let identity_pq = seed.identity_pq().unwrap();
    let device_id = DeviceId::new(id).unwrap();
    let mut devices = DeviceSet::new();
    devices.add(device_id, key).unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let list = signer.device_list(1, &devices).unwrap();
    VerifiedDeviceList::verify(&list, signer.keys(), None)
        .unwrap()
        .active_device(device_id)
        .unwrap()
}

fn address_text(device: &RemoteDevice) -> String {
    SessionRecordAddress::of(device)
        .unwrap()
        .as_str()
        .to_owned()
}

/// Lower-case hex written out with a digit table, so it does not repeat the code
/// under test.
fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
        text.push(char::from(b"0123456789abcdef"[usize::from(byte & 0x0F)]));
    }
    text
}

/// A1: the row of the key under any id is the prefix followed by that id and by
/// nothing else, so no part of the prefix depends on an id.
#[test]
fn the_address_of_a_key_under_any_device_id_is_the_prefix_and_the_id() {
    let key = fresh_key();
    let account = account_of(SEED_A);
    let prefix = SessionRecordKeyPrefix::of(&account, &key);
    for id in DEVICE_IDS {
        let address = address_text(&device(SEED_A, id, key));
        assert_eq!(address, format!("{}{id}", prefix.as_str()));
    }
}

/// A1: the input of the hash is the device key, through the one derivation the
/// sessions use (`device_key_hash`, whose known answer is pinned in `address.rs`).
#[test]
fn the_prefix_is_the_account_and_the_hash_of_the_device_key_in_hex() {
    let key = fresh_key();
    let account = account_of(SEED_A);
    let expected = format!(
        "{}.{}.",
        hex(account.as_bytes()),
        hex(&key.device_address_hash())
    );
    assert_eq!(
        SessionRecordKeyPrefix::of(&account, &key).as_str(),
        expected
    );
}

/// A2: another key of the account, under the very same id.
#[test]
fn the_address_of_another_key_of_the_account_does_not_match() {
    let key = fresh_key();
    let prefix = SessionRecordKeyPrefix::of(&account_of(SEED_A), &key);
    for id in DEVICE_IDS {
        let other = address_text(&device(SEED_A, id, fresh_key()));
        assert!(!other.starts_with(prefix.as_str()));
    }
}

/// A2: the very same key under another account.
#[test]
fn the_address_of_the_same_key_under_another_account_does_not_match() {
    let key = fresh_key();
    let prefix = SessionRecordKeyPrefix::of(&account_of(SEED_A), &key);
    for id in DEVICE_IDS {
        let other = address_text(&device(SEED_B, id, key));
        assert!(!other.starts_with(prefix.as_str()));
    }
}

/// A3: the address of id 1 is a text prefix of the address of id 12, so a prefix
/// that held any part of an id would cross from one row into the other. This one
/// ends where the key part ends: two names of 64 digits and their two separators.
#[test]
fn the_prefix_ends_at_the_key_part_and_holds_no_device_id() {
    let key = fresh_key();
    let prefix = SessionRecordKeyPrefix::of(&account_of(SEED_A), &key);
    let (id_1, id_12) = (
        address_text(&device(SEED_A, 1, key)),
        address_text(&device(SEED_A, 12, key)),
    );
    assert!(
        id_12.starts_with(&id_1),
        "the shape this test guards against"
    );
    assert_eq!(prefix.as_str().len(), 64 + 1 + 64 + 1);
    assert!(prefix.as_str().ends_with('.'));
    assert_eq!(id_1.strip_prefix(prefix.as_str()), Some("1"));
    assert_eq!(id_12.strip_prefix(prefix.as_str()), Some("12"));
}

/// The prefix of a key is one value, whichever device of the list it came from.
#[test]
fn the_prefix_taken_from_two_ids_of_a_key_is_the_same() {
    let key = fresh_key();
    let (id_1, id_12) = (device(SEED_A, 1, key), device(SEED_A, 12, key));
    assert_eq!(
        SessionRecordKeyPrefix::of(id_1.account_id(), id_1.key()).as_str(),
        SessionRecordKeyPrefix::of(id_12.account_id(), id_12.key()).as_str()
    );
}

#[test]
fn every_public_function_of_the_prefix_has_the_documented_signature() {
    let _: fn(&AccountId, &DeviceAuthPublicKey) -> SessionRecordKeyPrefix =
        SessionRecordKeyPrefix::of;
    let _: fn(&SessionRecordKeyPrefix) -> &str = SessionRecordKeyPrefix::as_str;
}
