// SPDX-License-Identifier: AGPL-3.0-only
//! The record `prekeys.rotation.v1`: its layout and the strict reader that
//! refuses every other shape with the reason of the rule it breaks. A real
//! signed bundle and its real sealed set; the reader opens no seed.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_crypto::{
    clock::Clock, device_auth::DeviceAuthKey, mothers, prekeys::PrivatePrekeys,
    registration_id::RegistrationId,
};
use pigeon_proto::directory::{DeviceBundle, limits::MAX_DEVICE_BUNDLE_BYTES};

use super::{LayoutError, OwnBundle, RotationRecord, RotationRecordError};
use crate::{
    account::Account,
    registration::{first_records_for_tests, network_ids},
};

/// A rotation time whose eight bytes are all different.
const ROTATED_AT: u64 = 0x0102_0304_0506_0708;

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_hours(500_000)
    }
}

/// A real bundle of the first device of test account A at version 1, the
/// facts of the own device the reader checks it against, and the set whose
/// current pair it is. Each call makes another pair of the same account.
fn signed_bundle() -> (DeviceBundle, OwnBundle, PrivatePrekeys) {
    let account =
        Account::from_seed_bytes(mothers::provisioning_a(), RegistrationId::generate()).unwrap();
    let device_key = DeviceAuthKey::generate_for_tests().unwrap();
    let networks = network_ids(&[b"public".to_vec()]).unwrap();
    let records = first_records_for_tests(&account, &device_key, networks, &TestClock).unwrap();
    let bundle = records.device_bundle;
    let own = OwnBundle {
        account_id: bundle.account_id,
        device_id: bundle.device_id,
        device_auth_public_key: bundle.device_auth_public_key,
        signed_bundle_version: bundle.version,
    };
    (bundle, own, records.private_prekeys)
}

/// The layout written out by hand: format, the time big-endian, the bundle.
fn layout(rotated_at: u64, bundle: &[u8]) -> Vec<u8> {
    let mut record = vec![1];
    record.extend_from_slice(&rotated_at.to_be_bytes());
    record.extend_from_slice(bundle);
    record
}

fn refusal(
    record: &[u8],
    own: &OwnBundle,
    prekeys: &PrivatePrekeys,
) -> Option<RotationRecordError> {
    RotationRecord::decode(record, own, prekeys).err()
}

#[test]
fn the_record_is_the_format_byte_the_time_big_endian_and_the_canonical_bundle_and_nothing_else() {
    let (bundle, own, prekeys) = signed_bundle();
    let bundle_bytes = bundle.encode().unwrap();
    let record = RotationRecord::new(ROTATED_AT, bundle.clone());

    let encoded = record.encode().ok();

    let mut expected = vec![1, 1, 2, 3, 4, 5, 6, 7, 8];
    expected.extend_from_slice(&bundle_bytes);
    assert_eq!(
        encoded.as_ref(),
        Some(&expected),
        "the header, then the bundle: public data only"
    );
    assert_eq!(expected, layout(ROTATED_AT, &bundle_bytes));
    let read = RotationRecord::decode(&expected, &own, &prekeys).unwrap();
    assert_eq!(read, record, "the round trip");
    assert_eq!(read.rotated_at(), ROTATED_AT);
    assert_eq!(read.bundle(), &bundle);
}

#[test]
fn a_record_of_the_first_second_is_read_and_one_of_second_zero_is_neither_written_nor_read() {
    let (bundle, own, prekeys) = signed_bundle();
    let bundle_bytes = bundle.encode().unwrap();

    let first = RotationRecord::decode(&layout(1, &bundle_bytes), &own, &prekeys);
    assert_eq!(first.map(|read| read.rotated_at()), Ok(1));

    assert_eq!(
        RotationRecord::new(0, bundle).encode(),
        Err(RotationRecordError::ZeroRotationTime)
    );
    assert_eq!(
        refusal(&layout(0, &bundle_bytes), &own, &prekeys),
        Some(RotationRecordError::ZeroRotationTime)
    );
}

#[test]
fn a_record_with_another_format_byte_is_refused() {
    let (bundle, own, prekeys) = signed_bundle();
    let valid = layout(ROTATED_AT, &bundle.encode().unwrap());
    assert_eq!(refusal(&valid, &own, &prekeys), None, "the twin");
    for format in [0, 2, 0xFF] {
        let mut record = valid.clone();
        record[0] = format;
        assert_eq!(
            refusal(&record, &own, &prekeys),
            Some(RotationRecordError::Layout(LayoutError::WrongFormat)),
            "format {format}"
        );
    }
}

#[test]
fn a_truncated_record_is_refused_by_its_layout_and_one_with_a_trailing_byte_by_its_bundle() {
    let (bundle, own, prekeys) = signed_bundle();
    let valid = layout(ROTATED_AT, &bundle.encode().unwrap());
    assert_eq!(refusal(&valid, &own, &prekeys), None, "the twin");
    for (name, record) in [
        ("empty", Vec::new()),
        ("the format byte only", valid[..1].to_vec()),
        ("the time cut", valid[..5].to_vec()),
    ] {
        assert_eq!(
            refusal(&record, &own, &prekeys),
            Some(RotationRecordError::Layout(LayoutError::WrongLength)),
            "{name}"
        );
    }
    let mut trailing = valid.clone();
    trailing.push(0);
    for (name, record) in [
        ("no bundle", valid[..9].to_vec()),
        (
            "the bundle cut by one byte",
            valid[..valid.len() - 1].to_vec(),
        ),
        ("a trailing byte", trailing),
    ] {
        assert_eq!(
            refusal(&record, &own, &prekeys),
            Some(RotationRecordError::Bundle),
            "{name}"
        );
    }
}

#[test]
fn a_record_over_the_bundle_cap_is_refused() {
    let (bundle, own, prekeys) = signed_bundle();
    let bundle_bytes = bundle.encode().unwrap();
    assert_eq!(
        refusal(&layout(ROTATED_AT, &bundle_bytes), &own, &prekeys),
        None,
        "the twin"
    );
    let mut oversize = bundle_bytes;
    oversize.resize(MAX_DEVICE_BUNDLE_BYTES + 1, 0);

    assert_eq!(
        refusal(&layout(ROTATED_AT, &oversize), &own, &prekeys),
        Some(RotationRecordError::Bundle)
    );
}

#[test]
fn a_bundle_that_does_not_re_encode_to_its_stored_bytes_is_refused() {
    let (bundle, own, prekeys) = signed_bundle();
    let mut bundle_bytes = bundle.encode().unwrap();
    assert_eq!(
        refusal(&layout(ROTATED_AT, &bundle_bytes), &own, &prekeys),
        None,
        "the twin"
    );
    // An unknown field 15 of value 0: protobuf reads past it, the bundle it
    // reads re-encodes without it.
    bundle_bytes.extend_from_slice(&[0x78, 0x00]);

    assert_eq!(
        refusal(&layout(ROTATED_AT, &bundle_bytes), &own, &prekeys),
        Some(RotationRecordError::Bundle)
    );
}

#[test]
fn a_bundle_of_another_account_device_or_device_key_is_refused() {
    let (bundle, own, prekeys) = signed_bundle();
    let valid = layout(ROTATED_AT, &bundle.encode().unwrap());
    assert_eq!(refusal(&valid, &own, &prekeys), None, "the twin");
    let mut other_account = bundle.clone();
    other_account.account_id[0] ^= 0x01;
    let mut other_device = bundle.clone();
    other_device.device_id = if bundle.device_id == 3 { 4 } else { 3 };
    let mut other_device_key = bundle.clone();
    other_device_key.device_auth_public_key[32] ^= 0x01;
    for (name, changed) in [
        ("account", other_account),
        ("device id", other_device),
        ("device key", other_device_key),
    ] {
        let record = layout(ROTATED_AT, &changed.encode().unwrap());
        assert_eq!(
            refusal(&record, &own, &prekeys),
            Some(RotationRecordError::NotOwnBundle),
            "another {name}"
        );
    }
}

#[test]
fn a_bundle_above_the_signed_counter_is_refused_and_one_at_it_is_read() {
    let (bundle, own, prekeys) = signed_bundle();
    let record = layout(ROTATED_AT, &bundle.encode().unwrap());
    let above = OwnBundle {
        signed_bundle_version: 0,
        ..own
    };
    let higher = OwnBundle {
        signed_bundle_version: 9,
        ..own
    };

    assert_eq!(
        refusal(&record, &above, &prekeys),
        Some(RotationRecordError::NotOwnBundle),
        "version 1 above a counter of 0"
    );
    assert_eq!(refusal(&record, &own, &prekeys), None, "at the counter");
    assert_eq!(refusal(&record, &higher, &prekeys), None, "below it");
}

#[test]
fn a_bundle_names_the_own_device_only_when_every_fact_holds() {
    let (bundle, own, _) = signed_bundle();
    assert!(own.names(&bundle), "the twin");
    let mut other_account = bundle.clone();
    other_account.account_id[0] ^= 0x01;
    let mut other_device = bundle.clone();
    other_device.device_id ^= 0x01;
    let mut other_device_key = bundle.clone();
    other_device_key.device_auth_public_key[1] ^= 0x01;
    let mut newer = bundle;
    newer.version = own.signed_bundle_version + 1;

    for (name, changed) in [
        ("account", other_account),
        ("device id", other_device),
        ("device key", other_device_key),
        ("a version above the counter", newer),
    ] {
        assert!(!own.names(&changed), "{name}");
    }
}

#[test]
fn a_bundle_naming_another_identity_key_or_a_second_encoding_of_the_own_one_is_refused() {
    let (bundle, own, prekeys) = signed_bundle();
    let valid = layout(ROTATED_AT, &bundle.encode().unwrap());
    assert_eq!(refusal(&valid, &own, &prekeys), None, "the twin");
    let mut other_account = bundle.clone();
    other_account.identity_public_key = mothers::account_keys_b()
        .unwrap()
        .identity_public_key()
        .serialize();
    assert_ne!(
        other_account.identity_public_key,
        bundle.identity_public_key
    );
    // The own key with bit 255 set: the same point to libsignal, which then
    // verifies the own prekey signatures under it; a second encoding.
    let mut high_bit = bundle.clone();
    high_bit.identity_public_key[32] |= 0b1000_0000;
    assert_ne!(high_bit.identity_public_key, bundle.identity_public_key);
    for (name, changed) in [
        ("another account's canonical key", other_account),
        ("the own key with bit 255 set", high_bit),
    ] {
        let record = layout(ROTATED_AT, &changed.encode().unwrap());
        assert_eq!(
            refusal(&record, &own, &prekeys),
            Some(RotationRecordError::NotCurrentPair),
            "{name}"
        );
    }
}

#[test]
fn a_bundle_whose_pair_is_not_the_current_one_is_refused() {
    let (bundle, own, prekeys) = signed_bundle();
    let record = layout(ROTATED_AT, &bundle.encode().unwrap());
    assert_eq!(refusal(&record, &own, &prekeys), None, "the twin");
    let (other_bundle, other_own, other_set) = signed_bundle();
    let other_record = layout(ROTATED_AT, &other_bundle.encode().unwrap());
    assert_eq!(
        refusal(&other_record, &other_own, &other_set),
        None,
        "the twin of the other pair"
    );
    assert_eq!(
        refusal(&record, &own, &other_set),
        Some(RotationRecordError::NotCurrentPair),
        "other ids"
    );

    // The same ids, the other pair's signed key with its valid signature.
    let mut other_signed_key = bundle.clone();
    other_signed_key.signed_prekey.public_key = other_bundle.signed_prekey.public_key;
    other_signed_key.signed_prekey.signature = other_bundle.signed_prekey.signature;
    let mut other_kyber_signature = bundle.clone();
    other_kyber_signature.kyber_prekey.signature[0] ^= 0x01;
    for (name, changed) in [
        ("the same ids with another signed key", other_signed_key),
        (
            "the same ids with another Kyber signature",
            other_kyber_signature,
        ),
    ] {
        let record = layout(ROTATED_AT, &changed.encode().unwrap());
        assert_eq!(
            refusal(&record, &own, &prekeys),
            Some(RotationRecordError::NotCurrentPair),
            "{name}"
        );
    }
}
