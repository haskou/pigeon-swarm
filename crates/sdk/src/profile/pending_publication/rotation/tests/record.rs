// SPDX-License-Identifier: AGPL-3.0-only
//! The record `prekeys.rotation.v1` (spec 3.2.1 rows P1 and P2): its layout,
//! the strict reader that refuses every other shape with a typed error and
//! never reads a damaged record as absent, and the step that sends and writes
//! nothing over a damaged or missing record. A real signed bundle and its real
//! sealed set; the reader opens no seed.

use pigeon_crypto::prekeys::PrivatePrekeys;
use pigeon_proto::directory::{DeviceBundle, limits::MAX_DEVICE_BUNDLE_BYTES};

use super::super::{OwnBundle, RECORD_NAME, RotationError, RotationRecord};
use super::{BundleNode, Device, ROTATED, assert_rotated, first_publication, held_of};

/// A rotation time whose eight bytes are all different.
const ROTATED_AT: u64 = 0x0102_0304_0506_0708;

/// A real bundle of the device of `device` at version 1, the facts of the own
/// device the reader checks it against, and the set whose current pair it is.
fn signed_bundle(device: &Device) -> (DeviceBundle, OwnBundle, PrivatePrekeys) {
    let (pending, private) = first_publication(&device.profile, &device.clock);
    let (bundle, _) = pending.into_messages();
    let own = OwnBundle {
        account_id: bundle.account_id,
        device_id: bundle.device_id,
        device_auth_public_key: bundle.device_auth_public_key,
        signed_bundle_version: 1,
    };
    (bundle, own, private)
}

/// Another first publication of the same device: another pair, signed by the
/// same identity, with its own bundle.
fn other_pair(device: &Device) -> (DeviceBundle, PrivatePrekeys) {
    let (pending, private) = first_publication(&device.profile, &device.clock);
    (pending.into_messages().0, private)
}

/// The layout written out by hand: format, the time big-endian, the bundle.
fn layout(rotated_at: u64, bundle: &[u8]) -> Vec<u8> {
    let mut record = vec![1];
    record.extend_from_slice(&rotated_at.to_be_bytes());
    record.extend_from_slice(bundle);
    record
}

fn refused(record: &[u8], own: &OwnBundle, prekeys: &PrivatePrekeys) -> bool {
    matches!(
        RotationRecord::decode(record, own, prekeys),
        Err(RotationError::RecordMalformed)
    )
}

// ---- the layout -----------------------------------------------------------------

#[test]
fn the_record_is_the_format_byte_the_time_big_endian_and_the_canonical_bundle_and_nothing_else() {
    let device = Device::fresh();
    let (bundle, own, prekeys) = signed_bundle(&device);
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
    assert_eq!(RECORD_NAME, "prekeys.rotation.v1");
    let read = RotationRecord::decode(&expected, &own, &prekeys).unwrap();
    assert_eq!(read, record, "the round trip");
    assert_eq!(read.rotated_at(), ROTATED_AT);
    assert_eq!(read.bundle(), &bundle);
}

#[test]
fn a_record_of_the_first_second_is_read_and_one_of_second_zero_is_neither_written_nor_read() {
    let device = Device::fresh();
    let (bundle, own, prekeys) = signed_bundle(&device);
    let bundle_bytes = bundle.encode().unwrap();

    let first = RotationRecord::decode(&layout(1, &bundle_bytes), &own, &prekeys);
    assert_eq!(first.map(|read| read.rotated_at()).ok(), Some(1));

    assert!(matches!(
        RotationRecord::new(0, bundle).encode(),
        Err(RotationError::RecordMalformed)
    ));
    assert!(refused(&layout(0, &bundle_bytes), &own, &prekeys));
}

// ---- the strict reader: one refusal each, beside its valid twin -----------------

#[test]
fn a_record_with_another_format_byte_is_refused() {
    let device = Device::fresh();
    let (bundle, own, prekeys) = signed_bundle(&device);
    let valid = layout(ROTATED_AT, &bundle.encode().unwrap());
    assert!(
        RotationRecord::decode(&valid, &own, &prekeys).is_ok(),
        "the twin"
    );
    for format in [0, 2, 0xFF] {
        let mut record = valid.clone();
        record[0] = format;
        assert!(refused(&record, &own, &prekeys), "format {format}");
    }
}

#[test]
fn a_truncated_record_or_one_with_a_trailing_byte_is_refused() {
    let device = Device::fresh();
    let (bundle, own, prekeys) = signed_bundle(&device);
    let valid = layout(ROTATED_AT, &bundle.encode().unwrap());
    assert!(
        RotationRecord::decode(&valid, &own, &prekeys).is_ok(),
        "the twin"
    );
    let mut trailing = valid.clone();
    trailing.push(0);
    for (name, record) in [
        ("empty", Vec::new()),
        ("the format byte only", valid[..1].to_vec()),
        ("the time cut", valid[..5].to_vec()),
        ("no bundle", valid[..9].to_vec()),
        (
            "the bundle cut by one byte",
            valid[..valid.len() - 1].to_vec(),
        ),
        ("a trailing byte", trailing),
    ] {
        assert!(refused(&record, &own, &prekeys), "{name}");
    }
}

#[test]
fn a_record_over_the_bundle_cap_is_refused() {
    let device = Device::fresh();
    let (bundle, own, prekeys) = signed_bundle(&device);
    let bundle_bytes = bundle.encode().unwrap();
    assert!(RotationRecord::decode(&layout(ROTATED_AT, &bundle_bytes), &own, &prekeys).is_ok());
    let mut oversize = bundle_bytes;
    oversize.resize(MAX_DEVICE_BUNDLE_BYTES + 1, 0);

    assert!(refused(&layout(ROTATED_AT, &oversize), &own, &prekeys));
}

#[test]
fn a_bundle_that_does_not_re_encode_to_its_stored_bytes_is_refused() {
    let device = Device::fresh();
    let (bundle, own, prekeys) = signed_bundle(&device);
    let mut bundle_bytes = bundle.encode().unwrap();
    assert!(RotationRecord::decode(&layout(ROTATED_AT, &bundle_bytes), &own, &prekeys).is_ok());
    // An unknown field 15 of value 0: protobuf reads past it, the bundle it
    // reads re-encodes without it.
    bundle_bytes.extend_from_slice(&[0x78, 0x00]);

    assert!(refused(&layout(ROTATED_AT, &bundle_bytes), &own, &prekeys));
}

#[test]
fn a_bundle_of_another_account_device_or_device_key_is_refused() {
    let device = Device::fresh();
    let (bundle, own, prekeys) = signed_bundle(&device);
    let valid = layout(ROTATED_AT, &bundle.encode().unwrap());
    assert!(
        RotationRecord::decode(&valid, &own, &prekeys).is_ok(),
        "the twin"
    );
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
        assert!(refused(&record, &own, &prekeys), "another {name}");
    }
}

#[test]
fn a_bundle_naming_another_identity_key_is_refused() {
    let device = Device::fresh();
    let (bundle, own, prekeys) = signed_bundle(&device);
    let valid = layout(ROTATED_AT, &bundle.encode().unwrap());
    assert!(
        RotationRecord::decode(&valid, &own, &prekeys).is_ok(),
        "the twin"
    );
    let mut other_account = bundle.clone();
    other_account.identity_public_key = pigeon_crypto::mothers::account_keys_b()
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
        assert!(refused(&record, &own, &prekeys), "{name}");
    }
}

#[test]
fn a_bundle_whose_pair_is_not_the_current_one_is_refused() {
    let device = Device::fresh();
    let (bundle, own, prekeys) = signed_bundle(&device);
    let record = layout(ROTATED_AT, &bundle.encode().unwrap());
    assert!(
        RotationRecord::decode(&record, &own, &prekeys).is_ok(),
        "the twin"
    );
    let (other_bundle, other_set) = other_pair(&device);
    let other_record = layout(ROTATED_AT, &other_bundle.encode().unwrap());
    assert!(
        RotationRecord::decode(&other_record, &own, &other_set).is_ok(),
        "the twin of the other pair"
    );
    assert!(refused(&record, &own, &other_set), "other ids");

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
        assert!(refused(&record, &own, &prekeys), "{name}");
    }
}

#[test]
fn a_bundle_above_the_signed_counter_is_refused_and_one_at_it_is_read() {
    let device = Device::fresh();
    let (bundle, own, prekeys) = signed_bundle(&device);
    let record = layout(ROTATED_AT, &bundle.encode().unwrap());
    let above = OwnBundle {
        signed_bundle_version: 0,
        ..own
    };
    let higher = OwnBundle {
        signed_bundle_version: 9,
        ..own
    };

    assert!(
        refused(&record, &above, &prekeys),
        "version 1 above a counter of 0"
    );
    assert!(
        RotationRecord::decode(&record, &own, &prekeys).is_ok(),
        "at the counter"
    );
    assert!(
        RotationRecord::decode(&record, &higher, &prekeys).is_ok(),
        "below it"
    );
}

// ---- the step over a damaged or missing record ------------------------------------

#[tokio::test]
async fn a_damaged_record_stops_the_step_with_a_typed_error_and_nothing_is_sent_or_written() {
    let device = Device::published();
    let old = device.current();
    device.at(ROTATED);
    let (_, node) = device.step(BundleNode::confirming()).await;
    assert_rotated(&device, old, 2, ROTATED, &node);
    let mut damaged = device.record().unwrap();
    damaged[0] = 2;
    device.profile.database.put(RECORD_NAME, &damaged).unwrap();
    let before = device.snapshot();

    let (result, node) = device.step(BundleNode::confirming()).await;

    assert!(
        matches!(result, Err(RotationError::RecordMalformed)),
        "{result:?}"
    );
    assert!(node.saw_nothing());
    assert_eq!(device.snapshot(), before);
}

#[tokio::test]
async fn a_retired_pair_held_without_its_record_is_a_typed_error_and_nothing_is_sent() {
    let device = Device::published();
    // A set rotated with no record of its rotation: what no step writes.
    let held = pigeon_store::private_prekeys::load_with_seal(
        &device.profile.database,
        &device.profile.root_key,
        device.profile.device().registration_id(),
        device.profile.device_id(),
    )
    .unwrap()
    .unwrap();
    let mut rotated = held_of(&device.profile).unwrap();
    let identity = crate::test_seed::from_provisioning(super::seed_bytes())
        .unwrap()
        .identity()
        .unwrap();
    rotated
        .rotate_static_prekeys(&identity, &device.clock)
        .unwrap();
    pigeon_store::private_prekeys::replace(
        &device.profile.database,
        &device.profile.root_key,
        device.profile.device().registration_id(),
        device.profile.device_id(),
        &held.sealed,
        &rotated,
    )
    .unwrap();
    device.at(ROTATED);
    let before = device.snapshot();

    let (result, node) = device.step(BundleNode::confirming()).await;

    assert!(
        matches!(result, Err(RotationError::RecordMissing)),
        "{result:?}"
    );
    assert!(node.saw_nothing());
    assert_eq!(device.snapshot(), before);

    // The twin: a pair retired by the step keeps its record and is sent.
    let twin = Device::published();
    twin.at(ROTATED);
    let _ = twin.step(BundleNode::confirming()).await;
    twin.at(ROTATED + 1);
    let (_, node) = twin
        .step(BundleNode::answering(super::Answer::TimedOut))
        .await;
    assert_eq!(node.only_bundle(), &twin.kept_bundle());
}
