// SPDX-License-Identifier: AGPL-3.0-only
//! Frozen vectors of the identity records: each committed record decodes,
//! re-encodes to the same bytes and rebuilds the committed signed message.
//! `pigeon-crypto` verifies the same records' signatures
//! (`crates/crypto/tests/it/identity_records.rs`), and
//! `tests/vectors/identity_records_oracle.py` rebuilds the signed messages and
//! checks the ML-DSA-87 signatures with OpenSSL, independently of this code.

use pigeon_proto::identity_records::{
    DEVICE_LIST_DOMAIN, DeviceList, DeviceState, Extension, IDENTITY_DOC_DOMAIN, IdentityDoc,
    IdentityRecordFields, NetworkId, PROFILE_DOMAIN, Profile, RecordExtras, Signed,
};

const VECTORS: &str = crate::vector_files::IDENTITY_RECORDS;

fn value(name: &str) -> Vec<u8> {
    let prefix = format!("{name} = ");
    let line = VECTORS
        .lines()
        .find(|line| line.starts_with(&prefix))
        .unwrap_or_else(|| panic!("vector {name} is missing"));
    unhex(&line[prefix.len()..])
}

fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "even number of hex digits");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex digit"))
        .collect()
}

#[test]
fn the_frozen_identity_doc_decodes_re_encodes_and_rebuilds_its_signed_message() {
    let encoded = value("identity_doc.encoded");
    let signed = Signed::<IdentityDoc>::decode(&encoded).expect("decodes");
    assert_eq!(signed.encode().expect("encodes"), encoded);
    let message = signed.fields.signed_message().expect("valid");
    assert_eq!(message, value("identity_doc.signed"));
    assert!(message.starts_with(IDENTITY_DOC_DOMAIN.as_bytes()));
    assert_eq!(signed.fields.account_id.to_vec(), value("account_id"));
    assert_eq!(signed.fields.version, 1);
    let networks: Vec<&[u8]> = signed
        .fields
        .network_ids
        .iter()
        .map(NetworkId::as_bytes)
        .collect();
    assert_eq!(networks, [b"family".as_slice(), b"public".as_slice()]);
}

#[test]
fn the_frozen_device_list_decodes_re_encodes_and_rebuilds_its_signed_message() {
    let encoded = value("device_list.encoded");
    let signed = Signed::<DeviceList>::decode(&encoded).expect("decodes");
    assert_eq!(signed.encode().expect("encodes"), encoded);
    let message = signed.fields.signed_message().expect("valid");
    assert_eq!(message, value("device_list.signed"));
    assert!(message.starts_with(DEVICE_LIST_DOMAIN.as_bytes()));
    assert_eq!(signed.fields.version, 2);
    // Three keys: device 1, and device 2 with its first key revoked and its
    // id given to a new key (spec §3.10.4).
    let states: Vec<(u8, DeviceState)> = signed
        .fields
        .devices
        .iter()
        .map(|entry| (entry.device_id, entry.state))
        .collect();
    assert_eq!(states.len(), 3);
    assert_eq!(
        states
            .iter()
            .filter(|(_, state)| *state == DeviceState::Revoked)
            .count(),
        1
    );
    assert_eq!(states.iter().filter(|(id, _)| *id == 2).count(), 2);
    // No checkpoint yet, and every key first listed by this list (spec
    // §3.10.3).
    assert_eq!((signed.fields.floor, signed.fields.compacted_count), (0, 0));
    assert!(
        signed
            .fields
            .devices
            .iter()
            .all(|entry| entry.added_at == 2)
    );
}

/// Spec §3.10.3 and §3.10.4 point 7: a compacted list carries its floor, its
/// count and each entry's `added_at` byte exact under its signed message, and
/// a tombstone at the floor stays in it.
#[test]
fn the_frozen_compacted_device_list_keeps_its_checkpoint_under_its_signed_message() {
    let encoded = value("device_list_compacted.encoded");
    let signed = Signed::<DeviceList>::decode(&encoded).expect("decodes");
    assert_eq!(signed.encode().expect("encodes"), encoded);
    let message = signed.fields.signed_message().expect("valid");
    assert_eq!(message, value("device_list_compacted.signed"));
    assert_eq!(signed.fields.version, 9);
    assert_eq!((signed.fields.floor, signed.fields.compacted_count), (6, 2));
    let mut entries: Vec<(DeviceState, u64)> = signed
        .fields
        .devices
        .iter()
        .map(|entry| (entry.state, entry.added_at))
        .collect();
    entries.sort_by_key(|(_, added_at)| *added_at);
    assert_eq!(
        entries,
        [
            (DeviceState::Listed, 1),
            (DeviceState::Revoked, 6),
            (DeviceState::Listed, 7),
        ]
    );
    // The same devices as `device_list`, under another checkpoint: the
    // checkpoint is signed, so the messages differ.
    assert_ne!(message, value("device_list.signed"));
}

#[test]
fn the_frozen_profile_decodes_re_encodes_and_rebuilds_its_signed_message() {
    let encoded = value("profile.encoded");
    let signed = Signed::<Profile>::decode(&encoded).expect("decodes");
    assert_eq!(signed.encode().expect("encodes"), encoded);
    let message = signed.fields.signed_message().expect("valid");
    assert_eq!(message, value("profile.signed"));
    assert!(message.starts_with(PROFILE_DOMAIN.as_bytes()));
    assert_eq!(signed.fields.version, 3);
    assert_eq!(signed.fields.display_name, "Alice");
    assert_eq!(signed.fields.bio, "Courier of notes.\nSecond line \u{3a9}");
    assert!(signed.fields.avatar_thumbnail.is_some());
    assert!(signed.fields.banner_thumbnail.is_some());
    assert!(signed.fields.avatar_original.is_some());
    assert!(signed.fields.banner_original.is_none());
}

/// The extras of the `<record>_extras` vectors: capabilities 3 and 70 000 and
/// one non-critical extension of type 5 (spec §3.10.3).
fn vector_extras() -> RecordExtras {
    let extension = Extension::new(5, false, b"op\x00\xff".to_vec()).expect("valid extension");
    RecordExtras::new(vec![3, 70_000], vec![extension]).expect("valid extras")
}

/// The signed-message tail of [`vector_extras`] (ADR 0011 section 2.2):
/// two capabilities, then one extension with its flag and value length.
const VECTOR_EXTRAS_TAIL: &[u8] = &[
    0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0x11, 0x70, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00,
    0x04, b'o', b'p', 0x00, 0xff,
];

/// The record of `name` and its `_extras` twin: each decodes and re-encodes to
/// its bytes, rebuilds its signed message, and the twin differs only by the
/// extras, which its signed message ends with.
fn check_extras_twin<F: IdentityRecordFields + PartialEq + std::fmt::Debug + Clone>(
    name: &str,
    decode: fn(&[u8]) -> Signed<F>,
    encode: fn(&Signed<F>) -> Vec<u8>,
    with_extras: fn(F, RecordExtras) -> F,
) {
    let plain = decode(&value(&format!("{name}.encoded")));
    let twin_bytes = value(&format!("{name}_extras.encoded"));
    let twin = decode(&twin_bytes);
    assert_eq!(encode(&twin), twin_bytes, "{name}");
    assert_eq!(plain.fields.extras(), &RecordExtras::empty(), "{name}");
    assert_eq!(twin.fields.extras(), &vector_extras(), "{name}");
    assert_eq!(
        with_extras(plain.fields.clone(), vector_extras()),
        twin.fields,
        "{name}"
    );
    let message = twin.fields.signed_message().expect("valid");
    assert_eq!(message, value(&format!("{name}_extras.signed")), "{name}");
    assert!(message.ends_with(VECTOR_EXTRAS_TAIL), "{name}");
    assert!(
        plain
            .fields
            .signed_message()
            .expect("valid")
            .ends_with(&[0x00, 0x00]),
        "{name}"
    );
}

#[test]
fn the_frozen_records_with_extras_keep_them_byte_exact_under_their_signed_message() {
    check_extras_twin(
        "identity_doc",
        |bytes| Signed::<IdentityDoc>::decode(bytes).expect("decodes"),
        |signed| signed.encode().expect("encodes"),
        |fields, extras| IdentityDoc { extras, ..fields },
    );
    check_extras_twin(
        "device_list",
        |bytes| Signed::<DeviceList>::decode(bytes).expect("decodes"),
        |signed| signed.encode().expect("encodes"),
        |fields, extras| DeviceList { extras, ..fields },
    );
    check_extras_twin(
        "profile",
        |bytes| Signed::<Profile>::decode(bytes).expect("decodes"),
        |signed| signed.encode().expect("encodes"),
        |fields, extras| Profile { extras, ..fields },
    );
}

/// Negative control: one changed byte anywhere in a frozen record either
/// fails to decode, or changes the signed message or a signature (so the
/// signature check downstream fails); it never leaves both as they were.
#[test]
fn a_changed_byte_in_a_frozen_record_changes_what_is_verified() {
    let encoded = value("device_list.encoded");
    let original = Signed::<DeviceList>::decode(&encoded).expect("decodes");
    let original_message = original.fields.signed_message().expect("valid");
    for at in 0..encoded.len() {
        let mut changed = encoded.clone();
        changed[at] ^= 0x01;
        if let Ok(signed) = Signed::<DeviceList>::decode(&changed) {
            let message = signed.fields.signed_message().expect("valid");
            assert!(
                message != original_message || signed.signature != original.signature,
                "byte {at}"
            );
        }
    }
}
