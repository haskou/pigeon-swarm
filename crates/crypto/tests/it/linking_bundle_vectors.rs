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

use crate::support;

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

const VECTORS: &str = crate::vector_files::LINKING_BUNDLE_V1;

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
    assert_eq!(bytes[176], 0x0A);
    assert_eq!(&bytes[1809..1817], &1_761_300_000_000_u64.to_be_bytes());
}

#[test]
fn the_frozen_bundle_verifies_and_names_the_frozen_account_and_queue() {
    let bundle = verified();
    assert_eq!(
        bundle.temporary_id().as_bytes().as_slice(),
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

// Case A4 of ADR 0025 section 6 item 12 (PS-619, review finding SL-R610 F1):
// the bundle signature is a real signature of one identity key over the wrong
// account, so the hash of the key and the signed account disagree. The `a4_*`
// entries share one identity key, prekeys and creation time; only
// `bundle_signature` differs between the three bundles.

/// Where `bundle_signature` starts: the end of the signed part (ADR 0025 section 2.2).
const BUNDLE_SIGNATURE_AT: usize = 1817;

fn a4_account(name: &str) -> [u8; 32] {
    entry(name).try_into().expect("32 bytes")
}

#[test]
fn the_a4_bundles_share_everything_but_the_bundle_signature() {
    let honest = entry("a4_honest_bundle");
    assert_eq!(honest.len(), 1881);
    assert_eq!(&honest[1..34], entry("a4_identity_public_key").as_slice());
    for name in ["a4_victim_bundle", "a4_no_domain_bundle"] {
        let forged = entry(name);
        assert_eq!(forged[..BUNDLE_SIGNATURE_AT], honest[..BUNDLE_SIGNATURE_AT]);
        assert_ne!(forged[BUNDLE_SIGNATURE_AT..], honest[BUNDLE_SIGNATURE_AT..]);
    }
}

#[test]
fn the_a4_honest_control_verifies_and_names_the_derived_account() {
    let bundle = VerifiedLinkingBundle::verify(
        LinkingBundle::parse(&entry("a4_honest_bundle")).expect("parses"),
    )
    .expect("the control verifies");
    assert_eq!(
        bundle.temporary_id().as_bytes(),
        &a4_account("a4_derived_account_id")
    );
}

#[test]
fn the_a4_signed_accounts_are_not_the_account_derived_from_the_key() {
    let derived = a4_account("a4_derived_account_id");
    assert_ne!(a4_account("a4_victim_account_id"), derived);
    assert_ne!(a4_account("a4_no_domain_account_id"), derived);
    assert_ne!(
        a4_account("a4_victim_account_id"),
        a4_account("a4_no_domain_account_id")
    );
}

#[test]
fn the_a4_bundles_are_well_formed_and_derive_the_frozen_account() {
    for name in ["a4_victim_bundle", "a4_no_domain_bundle"] {
        let canonical = LinkingBundle::parse(&entry(name))
            .expect("parses")
            .check_keys()
            .expect("canonical keys");
        assert_eq!(
            canonical.temporary_id().as_bytes(),
            &a4_account("a4_derived_account_id"),
            "{name}"
        );
    }
}

#[test]
fn a_bundle_whose_signature_covers_a_stored_victim_account_is_refused() {
    let bundle = LinkingBundle::parse(&entry("a4_victim_bundle")).expect("parses");
    assert_eq!(
        VerifiedLinkingBundle::verify(bundle).err(),
        Some(LinkingBundleError::InvalidSignature)
    );
}

#[test]
fn a_bundle_whose_signature_covers_the_hash_without_the_domain_is_refused() {
    let bundle = LinkingBundle::parse(&entry("a4_no_domain_bundle")).expect("parses");
    assert_eq!(
        VerifiedLinkingBundle::verify(bundle).err(),
        Some(LinkingBundleError::InvalidSignature)
    );
}

#[test]
fn the_a4_bundles_are_refused_by_the_split_check_too() {
    for name in ["a4_victim_bundle", "a4_no_domain_bundle"] {
        let canonical = LinkingBundle::parse(&entry(name))
            .expect("parses")
            .check_keys()
            .expect("canonical keys");
        assert_eq!(
            canonical.verify().err(),
            Some(LinkingBundleError::InvalidSignature),
            "{name}"
        );
    }
}

#[test]
fn the_code_check_names_the_victim_account_as_a_mismatch_before_any_signature() {
    let bundle = LinkingBundle::parse(&entry("a4_victim_bundle")).expect("parses");
    let fingerprint = bundle.fingerprint();
    assert_eq!(
        VerifiedLinkingBundle::verify_for_code(
            bundle,
            &a4_account("a4_victim_account_id"),
            &fingerprint,
        )
        .err(),
        Some(LinkingBundleError::AccountMismatch)
    );
}
