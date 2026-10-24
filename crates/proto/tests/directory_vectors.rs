// SPDX-License-Identifier: AGPL-3.0-only
//! Frozen vectors of the device bundle and the one-time prekey batch (card
//! PS-310, ADR 0014 section 2.6): each committed message decodes, re-encodes
//! to the same bytes and rebuilds the committed signed layout. `pigeon-crypto`
//! verifies the same messages' signatures
//! (`crates/crypto/tests/directory_vectors.rs`), and
//! `tests/vectors/directory_oracle.py` rebuilds the layouts independently of
//! this code.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_proto::directory::{
    DEVICE_BUNDLE_DOMAIN, DeviceBundle, PREKEY_BATCH_DOMAIN, PrekeyBatch,
};

const VECTORS: &str = include_str!("vectors/directory.txt");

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
fn the_frozen_bundle_decodes_re_encodes_and_rebuilds_its_signed_layout() {
    let encoded = value("device_bundle.encoded");
    let bundle = DeviceBundle::decode(&encoded).expect("decodes");
    assert_eq!(bundle.encode().expect("encodes"), encoded);
    let signed = value("device_bundle.signed");
    assert_eq!(bundle.signed_message(), signed);
    assert!(signed.starts_with(DEVICE_BUNDLE_DOMAIN));
    assert_eq!(bundle.account_id.to_vec(), value("account_id"));
    assert_eq!(
        bundle.identity_public_key.to_vec(),
        value("identity_public_key")
    );
    assert_eq!(
        bundle.device_auth_public_key.to_vec(),
        value("device_auth_public_key")
    );
    assert_eq!((bundle.device_id, bundle.version), (1, 1));
}

#[test]
fn the_frozen_batch_decodes_re_encodes_and_rebuilds_its_signed_layout() {
    let encoded = value("prekey_batch.encoded");
    let batch = PrekeyBatch::decode(&encoded).expect("decodes");
    assert_eq!(batch.encode().expect("encodes"), encoded);
    let signed = value("prekey_batch.signed");
    assert_eq!(
        batch.signed_message(&value("node_peer_id")).expect("valid"),
        signed
    );
    assert!(signed.starts_with(PREKEY_BATCH_DOMAIN));
    assert_eq!(batch.account_id.to_vec(), value("account_id"));
    assert_eq!(
        (
            batch.device_id,
            batch.sequence,
            batch.one_time_prekeys.len()
        ),
        (1, 1, 3)
    );
}

#[test]
fn a_changed_byte_of_the_frozen_bundle_changes_its_signed_layout() {
    // Planted change: the last byte of the bundle's Kyber prekey signature.
    let mut encoded = value("device_bundle.encoded");
    let signed = value("device_bundle.signed");
    let at = encoded
        .windows(64)
        .position(|window| window == &signed[signed.len() - 64..])
        .expect("the Kyber prekey signature is in the encoding");
    encoded[at + 63] ^= 1;
    let changed = DeviceBundle::decode(&encoded).expect("still decodes");
    assert_ne!(changed.signed_message(), signed);
}
