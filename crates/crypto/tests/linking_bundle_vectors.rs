// SPDX-License-Identifier: AGPL-3.0-only
//! The frozen vectors of the device-linking bundle (ADR 0025 sections 2.2 to
//! 2.4 and 2.6.5, card PS-594), read by the public API of `pigeon-crypto`.
//! `tests/vectors/linking_bundle_v1.txt` holds one bundle and one close proof
//! made with real libsignal keys; `tests/vectors/linking_bundle_oracle.py`
//! re-derives every hash and verifies every signature with no libsignal and no
//! `RustCrypto`, so the expected answers are not computed by the code under
//! test.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::collections::BTreeMap;
use std::sync::OnceLock;

use pigeon_crypto::identity_records::linking_bundle::bundle::LinkingBundle;
use pigeon_crypto::identity_records::linking_bundle::close_proof::LinkingCloseProof;
use pigeon_crypto::identity_records::linking_bundle::error::LinkingBundleError;
use pigeon_crypto::identity_records::linking_bundle::fingerprint::LinkingFingerprint;
use pigeon_crypto::identity_records::linking_bundle::verified::VerifiedLinkingBundle;
use pigeon_crypto::mailbox_proof::MailboxProofError;
use pigeon_proto::challenge::ChallengeNonce;
use support::from_hex;

const VECTORS: &str = include_str!("vectors/linking_bundle_v1.txt");

/// The vector file, read once.
fn vectors() -> &'static BTreeMap<String, Vec<u8>> {
    static PARSED: OnceLock<BTreeMap<String, Vec<u8>>> = OnceLock::new();
    PARSED.get_or_init(|| {
        VECTORS
            .lines()
            .filter(|line| !line.starts_with('#') && !line.is_empty())
            .map(|line| {
                let (name, hex) = line.split_once('=').expect("name=hex");
                (name.to_owned(), from_hex(hex))
            })
            .collect()
    })
}

fn entry(name: &str) -> Vec<u8> {
    vectors().get(name).expect("the vector exists").clone()
}

fn nonce() -> ChallengeNonce {
    ChallengeNonce::new(entry("nonce").try_into().expect("32 bytes"))
}

fn verified() -> VerifiedLinkingBundle {
    VerifiedLinkingBundle::verify(LinkingBundle::parse(&entry("bundle")).expect("parses"))
        .expect("the frozen bundle verifies")
}

#[test]
fn the_frozen_bundle_is_1881_bytes_with_the_fields_at_the_adr_offsets() {
    let bytes = entry("bundle");
    assert_eq!(bytes.len(), 1881);
    assert_eq!(bytes[0], 0x01);
    assert_eq!(&bytes[1..34], entry("identity_public_key").as_slice());
    assert_eq!(&bytes[34..67], entry("device_auth_public_key").as_slice());
    assert_eq!(bytes[75], 0x05);
    assert_eq!(bytes[176], 0x08);
    assert_eq!(&bytes[1809..1817], &1_761_300_000_000_u64.to_be_bytes());
}

#[test]
fn the_frozen_bundle_verifies_and_names_the_frozen_account_and_queue() {
    let bundle = verified();
    assert_eq!(
        bundle.account_id().as_bytes().as_slice(),
        entry("account_id")
    );
    assert_eq!(
        bundle.intro_queue_key().as_bytes().as_slice(),
        entry("intro_queue_key")
    );
    assert_eq!(bundle.created_at_ms(), 1_761_300_000_000);
    assert_eq!(bundle.as_bytes().as_slice(), entry("bundle"));
}

#[test]
fn the_frozen_fingerprint_is_the_hash_of_the_prefix_and_the_bundle() {
    let fingerprint = LinkingBundle::parse(&entry("bundle"))
        .expect("parses")
        .fingerprint();
    assert_eq!(fingerprint.as_bytes().as_slice(), entry("fingerprint"));
}

#[test]
fn the_code_check_accepts_the_frozen_code_values() {
    let account: [u8; 32] = entry("account_id").try_into().expect("32 bytes");
    let fingerprint = LinkingFingerprint::from_bytes(&entry("fingerprint")).expect("32 bytes");
    let bundle = LinkingBundle::parse(&entry("bundle")).expect("parses");
    assert!(VerifiedLinkingBundle::verify_for_code(bundle, &account, &fingerprint).is_ok());
}

#[test]
fn a_changed_byte_of_the_frozen_bundle_is_refused_by_the_code_check() {
    let account: [u8; 32] = entry("account_id").try_into().expect("32 bytes");
    let fingerprint = LinkingFingerprint::from_bytes(&entry("fingerprint")).expect("32 bytes");
    let mut bytes = entry("bundle");
    bytes[1809] ^= 0x01;
    let bundle = LinkingBundle::parse(&bytes).expect("still well formed");
    assert_eq!(
        VerifiedLinkingBundle::verify_for_code(bundle, &account, &fingerprint).err(),
        Some(LinkingBundleError::FingerprintMismatch)
    );
}

#[test]
fn the_frozen_close_proof_verifies_for_its_node_account_and_nonce() {
    let proof = LinkingCloseProof::from_bytes(&entry("close_proof")).expect("64 bytes");
    assert_eq!(
        proof.verify(&verified(), &entry("node_peer_id"), &nonce()),
        Ok(())
    );
}

#[test]
fn the_frozen_close_proof_fails_for_another_node_or_nonce() {
    let proof = LinkingCloseProof::from_bytes(&entry("close_proof")).expect("64 bytes");
    let mut other_node = entry("node_peer_id");
    other_node[2] ^= 0x01;
    assert_eq!(
        proof.verify(&verified(), &other_node, &nonce()),
        Err(MailboxProofError::InvalidSignature)
    );
    let other_nonce = ChallengeNonce::new([0xa0; 32]);
    assert_eq!(
        proof.verify(&verified(), &entry("node_peer_id"), &other_nonce),
        Err(MailboxProofError::InvalidSignature)
    );
}
