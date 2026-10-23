// SPDX-License-Identifier: AGPL-3.0-only
//! Frozen vectors of the identity records (card PS-020 criterion 3): each
//! committed record decodes, re-encodes to the same bytes and rebuilds the
//! committed signed message. `pigeon-crypto` verifies the same records'
//! signatures (`crates/crypto/tests/identity_records.rs`), and
//! `tests/vectors/identity_records_oracle.py` rebuilds the signed messages and
//! checks the ML-DSA-65 signatures with OpenSSL, independently of this code.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_proto::identity_records::{
    DEVICE_LIST_DOMAIN, DeviceList, DeviceState, IDENTITY_DOC_DOMAIN, IdentityDoc,
    IdentityRecordFields, NetworkId, PROFILE_DOMAIN, Profile, Signed,
};

const VECTORS: &str = include_str!("vectors/identity_records.txt");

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
    assert!(message.starts_with(IDENTITY_DOC_DOMAIN));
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
    assert!(message.starts_with(DEVICE_LIST_DOMAIN));
    assert_eq!(signed.fields.version, 2);
    // Three keys: device 1, and device 2 with its first key revoked and its
    // id given to a new key (decision Q3).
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
}

#[test]
fn the_frozen_profile_decodes_re_encodes_and_rebuilds_its_signed_message() {
    let encoded = value("profile.encoded");
    let signed = Signed::<Profile>::decode(&encoded).expect("decodes");
    assert_eq!(signed.encode().expect("encodes"), encoded);
    let message = signed.fields.signed_message().expect("valid");
    assert_eq!(message, value("profile.signed"));
    assert!(message.starts_with(PROFILE_DOMAIN));
    assert_eq!(signed.fields.version, 3);
    assert_eq!(signed.fields.display_name, "Alice");
    assert!(signed.fields.avatar_thumbnail.is_some());
    assert!(signed.fields.banner_thumbnail.is_some());
    assert!(signed.fields.avatar_original.is_some());
    assert!(signed.fields.banner_original.is_none());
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
