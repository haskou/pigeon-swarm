// SPDX-License-Identifier: AGPL-3.0-only
//! The checkpoint of a `DeviceList` in `pigeon-proto` (spec §3.10.3 and
//! §3.10.4 point 7.1, ADR 0011 §2.2): its fields `floor`, `compacted_count`
//! and the per-entry `added_at`, their canonical rules at step 3 of the record
//! check list, their place in the signed layout and on the wire, and the size
//! bound of a list with every field at its largest.
//!
//! Each rule is checked on the three paths that must agree: `validate`,
//! `signed_message` and the decoder of untrusted bytes. The wire bytes are
//! built here from the generated message, not by the codec under test, so a
//! codec that drops a field cannot pass by agreeing with itself.

use prost::Message as _;

use pigeon_proto::identity_records::{
    DEVICE_LIST_DOMAIN, DeviceEntry, DeviceList, DeviceState, Extension, IdentityRecordFields,
    MAX_CAPABILITIES, MAX_DEVICE_ENTRIES, MAX_EXTENSION_BYTES, MAX_EXTENSIONS, MAX_RECORD_BYTES,
    RECORD_FORMAT, RecordEncodingError, RecordExtras, RecordSignature, Signed, wire,
};

/// The bound of a `DeviceList` at 1 024 entries with every field at its
/// largest (spec §3.10.3, "Caps").
const DEVICE_LIST_BOUND: usize = 62_707;
/// The exact encoded bound of one entry at its largest (spec §3.10.3).
const ENTRY_BOUND: usize = 52;
const _: () = assert!(DEVICE_LIST_BOUND <= MAX_RECORD_BYTES);

fn signature() -> RecordSignature {
    RecordSignature::new([0xc1; 64], Box::new([0xd2; 4627]))
}

fn key(byte: u8) -> [u8; 33] {
    let mut key = [0x05; 33];
    key[1] = byte;
    key
}

fn entry(byte: u8, state: DeviceState, added_at: u64) -> DeviceEntry {
    DeviceEntry {
        auth_public_key: key(byte),
        device_id: 1,
        state,
        added_at,
    }
}

/// A valid list at version 10 with floor 4 after two dropped tombstones: a
/// live key first listed below the floor (allowed: the floor revokes only
/// what the list omits) and a tombstone at the floor.
fn checkpointed() -> DeviceList {
    DeviceList {
        account_id: [0xa1; 32],
        version: 10,
        floor: 4,
        compacted_count: 2,
        devices: vec![
            entry(0x10, DeviceState::Listed, 2),
            entry(0x20, DeviceState::Revoked, 4),
        ],
        extras: RecordExtras::empty(),
    }
}

/// The wire message of `list`, built from the generated type field by field.
fn wire_of(list: &DeviceList) -> wire::DeviceList {
    let signature = signature();
    wire::DeviceList {
        account_id: list.account_id.to_vec(),
        version: list.version,
        devices: list
            .devices
            .iter()
            .map(|entry| wire::DeviceEntry {
                auth_public_key: entry.auth_public_key.to_vec(),
                device_id: u32::from(entry.device_id),
                revoked: entry.state == DeviceState::Revoked,
                added_at: entry.added_at,
            })
            .collect(),
        classical_signature: signature.classical().to_vec(),
        post_quantum_signature: signature.post_quantum().to_vec(),
        format: RECORD_FORMAT,
        capabilities: list.extras.capabilities().to_vec(),
        extensions: list
            .extras
            .extensions()
            .iter()
            .map(|extension| wire::Extension {
                r#type: extension.extension_type(),
                critical: extension.is_critical(),
                value: extension.value().to_vec(),
            })
            .collect(),
        floor: list.floor,
        compacted_count: list.compacted_count,
    }
}

fn wire_bytes(list: &DeviceList) -> Vec<u8> {
    wire_of(list).encode_to_vec()
}

/// The three paths that read a list agree on `expected`: `validate`,
/// `signed_message` and the decoder of its wire bytes.
fn assert_refused(list: &DeviceList, expected: &RecordEncodingError) {
    assert_eq!(list.validate().as_ref(), Err(expected), "validate");
    assert_eq!(
        list.signed_message().map(drop).as_ref(),
        Err(expected),
        "signed_message"
    );
    assert_eq!(
        Signed::<DeviceList>::decode(&wire_bytes(list))
            .map(drop)
            .as_ref(),
        Err(expected),
        "decode"
    );
}

/// The control of `assert_refused`: the list passes the three paths, and
/// decodes to exactly its values.
fn assert_accepted(list: &DeviceList) {
    assert_eq!(list.validate(), Ok(()), "validate");
    assert!(list.signed_message().is_ok(), "signed_message");
    let decoded = Signed::<DeviceList>::decode(&wire_bytes(list)).expect("decode");
    assert_eq!(&decoded.fields, list, "decoded values");
}

#[test]
fn a_valid_checkpoint_passes_and_decodes_to_its_values() {
    assert_accepted(&checkpointed());
}

#[test]
fn a_floor_above_the_version_is_refused() {
    let mut list = checkpointed();
    // The tombstone becomes a live key, so the floor above the version is
    // the one rule broken.
    list.devices[1].state = DeviceState::Listed;
    list.floor = 11;
    assert_refused(
        &list,
        &RecordEncodingError::FloorAboveVersion {
            floor: 11,
            version: 10,
        },
    );
    list.floor = 10;
    assert_accepted(&list);
}

#[test]
fn a_tombstone_added_below_the_floor_is_refused() {
    let mut list = checkpointed();
    list.devices[1].added_at = 3;
    assert_refused(
        &list,
        &RecordEncodingError::TombstoneBelowFloor {
            added_at: 3,
            floor: 4,
        },
    );
    // A live key below the floor is no second encoding: the floor revokes
    // only what the list omits.
    list.devices[1].state = DeviceState::Listed;
    assert_accepted(&list);
}

#[test]
fn added_at_zero_or_above_the_version_is_refused() {
    for added_at in [0, 11, u64::MAX] {
        let mut list = checkpointed();
        list.devices[0].added_at = added_at;
        assert_refused(
            &list,
            &RecordEncodingError::AddedAtOutOfRange {
                added_at,
                version: 10,
            },
        );
    }
    for added_at in [1, 10] {
        let mut list = checkpointed();
        list.devices[0].added_at = added_at;
        assert_accepted(&list);
    }
}

#[test]
fn a_zero_floor_with_a_nonzero_count_is_refused_and_the_reverse() {
    let mut list = checkpointed();
    list.floor = 0;
    assert_refused(
        &list,
        &RecordEncodingError::CheckpointMismatch {
            floor: 0,
            compacted_count: 2,
        },
    );
    let mut list = checkpointed();
    list.compacted_count = 0;
    assert_refused(
        &list,
        &RecordEncodingError::CheckpointMismatch {
            floor: 4,
            compacted_count: 0,
        },
    );
    let mut list = checkpointed();
    list.floor = 0;
    list.compacted_count = 0;
    assert_accepted(&list);
}

/// The layout of ADR 0011 §2.2, written out by hand.
#[test]
fn the_signed_message_carries_the_checkpoint_byte_for_byte() {
    let mut expected = DEVICE_LIST_DOMAIN.as_bytes().to_vec();
    expected.extend_from_slice(&[0xa1; 32]);
    expected.extend_from_slice(&10_u64.to_be_bytes());
    expected.extend_from_slice(&4_u64.to_be_bytes());
    expected.extend_from_slice(&2_u32.to_be_bytes());
    expected.extend_from_slice(&2_u16.to_be_bytes());
    expected.extend_from_slice(&key(0x10));
    expected.extend_from_slice(&[0x01, 0x01]);
    expected.extend_from_slice(&2_u64.to_be_bytes());
    expected.extend_from_slice(&key(0x20));
    expected.extend_from_slice(&[0x01, 0x02]);
    expected.extend_from_slice(&4_u64.to_be_bytes());
    expected.extend_from_slice(&[0x00, 0x00]);
    assert_eq!(checkpointed().signed_message(), Ok(expected));
}

#[test]
fn every_part_of_the_checkpoint_changes_the_signed_message() {
    let base = checkpointed().signed_message().expect("valid list");
    let mut floor = checkpointed();
    floor.floor = 3;
    let mut count = checkpointed();
    count.compacted_count = 3;
    let mut live_added_at = checkpointed();
    live_added_at.devices[0].added_at = 3;
    let mut tombstone_added_at = checkpointed();
    tombstone_added_at.devices[1].added_at = 5;
    for (name, changed) in [
        ("floor", floor),
        ("compacted_count", count),
        ("added_at of a live entry", live_added_at),
        ("added_at of a tombstone", tombstone_added_at),
    ] {
        let message = changed.signed_message().expect("valid list");
        assert_ne!(message, base, "{name} is not signed");
    }
}

/// `floor = 9` and `compacted_count = 10` of `DeviceList`, `added_at = 4` of
/// `DeviceEntry` (spec §3.10.3, "Fields"), through the codec under test.
#[test]
fn the_checkpoint_fields_have_their_agreed_field_numbers() {
    let message = wire::DeviceList {
        floor: 4,
        compacted_count: 2,
        devices: vec![wire::DeviceEntry {
            added_at: 3,
            ..wire::DeviceEntry::default()
        }],
        ..wire::DeviceList::default()
    }
    .encode_to_vec();
    assert_eq!(message, [0x1a, 0x02, 0x20, 0x03, 0x48, 0x04, 0x50, 0x02]);

    let signed = Signed {
        fields: checkpointed(),
        signature: signature(),
    };
    let encoded = signed.encode().expect("valid list");
    assert_eq!(encoded, wire_bytes(&checkpointed()), "codec wire bytes");
}

/// A list with 1 024 tombstones, every number and the extras at their
/// largest, fits the bound and the record cap and decodes to its values.
#[test]
fn a_list_with_every_checkpoint_field_at_its_largest_fits_the_record_cap() {
    let devices = (0..MAX_DEVICE_ENTRIES)
        .map(|index| {
            let mut auth_public_key = [0xff; 33];
            auth_public_key[0] = 0x05;
            auth_public_key[1..3]
                .copy_from_slice(&u16::try_from(index).expect("small").to_be_bytes());
            DeviceEntry {
                auth_public_key,
                device_id: 127,
                state: DeviceState::Revoked,
                added_at: u64::MAX,
            }
        })
        .collect();
    let capabilities = (0..MAX_CAPABILITIES)
        .map(|index| u32::MAX - u32::try_from(MAX_CAPABILITIES - index - 1).expect("small"))
        .collect();
    let value_bytes = MAX_EXTENSION_BYTES / MAX_EXTENSIONS;
    let extensions = (0..MAX_EXTENSIONS)
        .map(|index| {
            let extension_type =
                u32::MAX - u32::try_from(MAX_EXTENSIONS - index - 1).expect("small");
            Extension::new(extension_type, false, vec![0xee; value_bytes]).expect("extension")
        })
        .collect();
    let list = DeviceList {
        account_id: [0xff; 32],
        version: u64::MAX,
        floor: u64::MAX,
        compacted_count: u32::MAX,
        devices,
        extras: RecordExtras::new(capabilities, extensions).expect("extras"),
    };
    // The bound holds for the generated message itself, whatever the codec
    // writes.
    let wire_len = wire_bytes(&list).len();
    assert!(wire_len <= DEVICE_LIST_BOUND, "wire bytes {wire_len}");
    assert!(
        wire_len >= MAX_DEVICE_ENTRIES * ENTRY_BOUND,
        "wire bytes {wire_len}"
    );
    assert_accepted(&list);
    let encoded = Signed {
        fields: list.clone(),
        signature: signature(),
    }
    .encode()
    .expect("valid list");
    assert!(
        encoded.len() >= MAX_DEVICE_ENTRIES * ENTRY_BOUND,
        "every entry carries its added_at at full width: {}",
        encoded.len()
    );
    assert!(encoded.len() <= DEVICE_LIST_BOUND, "{}", encoded.len());
}

/// Each checkpoint field decodes in its one canonical spelling only: an
/// explicit default and a padded varint are refused, the plain varint reads.
#[test]
fn a_checkpoint_field_decodes_only_in_its_one_spelling() {
    let list = checkpointed();
    let canonical = wire_bytes(&list);
    let decoded = Signed::<DeviceList>::decode(&canonical).expect("canonical spelling");
    assert_eq!(decoded.fields, list);

    let mut zero = list.clone();
    zero.floor = 0;
    zero.compacted_count = 0;
    let plain = wire_bytes(&zero);
    for appended in [[0x48, 0x00].as_slice(), &[0x50, 0x00]] {
        let mut explicit_default = plain.clone();
        explicit_default.extend_from_slice(appended);
        assert_eq!(
            Signed::<DeviceList>::decode(&explicit_default).map(drop),
            Err(RecordEncodingError::NotCanonical),
            "explicit default {appended:02x?}"
        );
    }

    let floor_field = [0x48, 0x04];
    let at = canonical
        .windows(floor_field.len())
        .rposition(|window| window == floor_field)
        .expect("floor field");
    let mut padded = canonical[..at].to_vec();
    padded.extend_from_slice(&[0x48, 0x84, 0x00]);
    padded.extend_from_slice(&canonical[at + floor_field.len()..]);
    assert_eq!(
        Signed::<DeviceList>::decode(&padded).map(drop),
        Err(RecordEncodingError::NotCanonical),
        "padded floor varint"
    );
}
