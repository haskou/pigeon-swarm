// SPDX-License-Identifier: AGPL-3.0-only
//! Steps 7 and 8 of ADR 0025 §2.6.1: the key forms, then the derived account.
//! The canonical check comes before anything is hashed or verified.

use sha2::{Digest as _, Sha256};

use super::temporary_id::LinkingTemporaryId;
use super::tests::{
    CREATED_AT_MS, bundle_bytes, fields_of, forge, identity, message, parse, sign_bytes,
};
use crate::identity_records::linking_bundle::error::LinkingBundleError;
use crate::identity_records::linking_bundle::temporary::sign_linking_bundle;
use crate::identity_records::linking_bundle::verified::VerifiedLinkingBundle;
use pigeon_keys::test_support::libsignal_reads_and_verifies;

const IDENTITY_AT: usize = 1;
const DEVICE_AT: usize = 34;
const SIGNED_PREKEY_AT: usize = 75;

/// The second encoding of a curve key that libsignal alone reads: bit 255 of
/// the `u` coordinate set (ADR 0001 section 2.9).
fn with_bit_255_set(bytes: &mut [u8], key_at: usize) {
    bytes[key_at + 32] |= 0x80;
}

#[test]
fn the_account_is_the_hash_of_the_canonical_identity_key() {
    let identity = identity();
    let bundle = parse(&bundle_bytes(&identity))
        .check_keys()
        .expect("canonical");
    let mut hasher = Sha256::new();
    hasher.update(b"pigeon.account-id.v1");
    hasher.update(identity.identity_public_key().serialize());
    assert_eq!(
        bundle.temporary_id().as_bytes().as_slice(),
        &*hasher.finalize()
    );
    assert_eq!(bundle.temporary_id(), &identity.temporary_id());
}

#[test]
fn a_non_canonical_key_is_refused_in_each_of_the_three_curve_key_places() {
    for at in [IDENTITY_AT, DEVICE_AT, SIGNED_PREKEY_AT] {
        let mut bytes = bundle_bytes(&identity());
        with_bit_255_set(&mut bytes, at);
        let bundle = parse(&bytes);
        assert_eq!(
            bundle.clone().check_keys().expect_err("refused"),
            LinkingBundleError::InvalidKey,
            "offset {at}"
        );
        // The whole check reports the key, not the signature that no longer
        // fits: the canonical form is checked first.
        assert_eq!(
            VerifiedLinkingBundle::verify(bundle).expect_err("refused"),
            LinkingBundleError::InvalidKey,
            "offset {at}"
        );
    }
}

#[test]
fn an_aliased_identity_key_that_libsignal_would_verify_is_refused() {
    // The attack of ADR 0001 section 2.9: the same key with bit 255 set hashes
    // to a second `AccountId`. The signer signs the aliased bytes, which
    // libsignal accepts, so only the canonical check stops it.
    let identity = identity();
    let mut fields = fields_of(&identity);
    fields.identity_public_key[32] |= 0x80;
    let mut hasher = Sha256::new();
    hasher.update(b"pigeon.account-id.v1");
    hasher.update(fields.identity_public_key);
    let alias_account: [u8; 32] = hasher.finalize().into();
    assert_ne!(&alias_account, identity.temporary_id().as_bytes());
    let bytes = forge(&fields, &alias_account, &identity);

    let signature: [u8; 64] = bytes[1817..].try_into().expect("signature");
    assert!(
        libsignal_reads_and_verifies(
            &fields.identity_public_key,
            &message(&alias_account, &fields),
            &signature
        ),
        "control: libsignal alone verifies the aliased bundle"
    );
    assert_eq!(
        VerifiedLinkingBundle::verify(parse(&bytes)).expect_err("refused"),
        LinkingBundleError::InvalidKey
    );
}

#[test]
fn a_key_that_is_not_a_curve_point_is_refused() {
    let mut bytes = bundle_bytes(&identity());
    // Type byte right, coordinate of small order: all zero.
    bytes[IDENTITY_AT + 1..IDENTITY_AT + 33].fill(0);
    assert_eq!(
        parse(&bytes).check_keys().expect_err("refused"),
        LinkingBundleError::InvalidKey
    );
}

#[test]
fn the_check_keys_stage_names_the_account_without_verifying_a_signature() {
    // A canonical bundle whose three signatures are noise: `check_keys` passes
    // and gives the node its account for the lookups and caps (steps 9 to 11);
    // the signatures decide afterwards (step 12).
    let identity = identity();
    let mut fields = fields_of(&identity);
    fields.bundle_signature = [0x11; 64];
    fields.signed_prekey_signature = [0x22; 64];
    fields.kyber_prekey_signature = [0x33; 64];
    let bytes = *fields.encode().expect("encodes");
    let canonical = parse(&bytes).check_keys().expect("canonical keys");
    assert_eq!(canonical.temporary_id(), &identity.temporary_id());
    assert_eq!(canonical.as_bytes(), &bytes);
    assert_eq!(canonical.created_at_ms(), CREATED_AT_MS);
    assert_eq!(
        canonical.verify().expect_err("noise"),
        LinkingBundleError::InvalidSignature
    );
}

#[test]
fn the_account_of_a_verified_bundle_is_the_one_check_keys_derived() {
    let identity = identity();
    let verified = sign_linking_bundle(&identity, CREATED_AT_MS).expect("signed");
    let derived = LinkingTemporaryId::of(verified.identity_public_key());
    assert_eq!(verified.temporary_id(), &derived);
    let _ = sign_bytes;
}
