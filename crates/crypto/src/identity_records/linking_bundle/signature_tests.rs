// SPDX-License-Identifier: AGPL-3.0-only
//! Step 12 of ADR 0025 §2.6.1: the three `XEdDSA` signatures under the
//! identity key, each with a canonical scalar, over the bytes of §2.3.

use pigeon_proto::mailbox_v1::{INTRO_READ_DOMAIN, LINKING_BUNDLE_DOMAIN};

use super::tests::{
    CREATED_AT_MS, bundle_bytes, fields_of, forge, identity, message, parse, sign_bytes, signed,
};
use crate::identity_records::linking_bundle::error::LinkingBundleError;
use crate::identity_records::linking_bundle::fingerprint::LinkingFingerprint;
use crate::identity_records::linking_bundle::temporary::sign_linking_bundle;
use crate::identity_records::linking_bundle::verified::VerifiedLinkingBundle;
use pigeon_keys::test_support::with_group_order_added;

const BUNDLE_SIGNATURE_AT: usize = 1817;
const SIGNED_PREKEY_SIGNATURE_AT: usize = 108;
const KYBER_SIGNATURE_AT: usize = 1745;

fn refused(bytes: &[u8]) -> LinkingBundleError {
    VerifiedLinkingBundle::verify(parse(bytes)).expect_err("the bundle must be refused")
}

fn signature_at(bytes: &[u8], at: usize) -> [u8; 64] {
    bytes[at..at + 64].try_into().expect("64 bytes")
}

#[test]
fn a_bundle_signed_by_the_honest_signer_verifies() {
    let identity = identity();
    let verified =
        VerifiedLinkingBundle::verify(parse(&bundle_bytes(&identity))).expect("verifies");
    assert_eq!(verified.temporary_id(), &identity.temporary_id());
    assert_eq!(verified.created_at_ms(), CREATED_AT_MS);
}

#[test]
fn the_signed_message_is_1873_bytes_domain_account_and_the_first_1817_bytes() {
    let identity = identity();
    let bytes = bundle_bytes(&identity);
    let bundle = parse(&bytes);
    let fields = crate::identity_records::linking_bundle::verified::signed_fields(
        &identity.temporary_id(),
        bundle.fields(),
    );
    let message = [LINKING_BUNDLE_DOMAIN.as_bytes(), &fields].concat();
    assert_eq!(message.len(), 1873);
    assert_eq!(&message[..24], b"pigeon.linking-bundle.v1");
    assert_eq!(&message[24..56], identity.temporary_id().as_bytes());
    assert_eq!(&message[56..], &bytes[..1817]);
}

/// A foreign key over the bundle's account, and the bundle's own key over the
/// foreign account (the verifier derives the account from the key).
#[test]
fn a_bundle_signature_by_a_foreign_key_or_for_another_account_is_refused() {
    let identity = identity();
    let foreign = super::tests::identity();
    for (case, account, signer) in [
        ("a foreign key", identity.temporary_id(), &foreign),
        ("another account", foreign.temporary_id(), &identity),
    ] {
        let bytes = forge(&fields_of(&identity), account.as_bytes(), signer);
        assert_eq!(
            refused(&bytes),
            LinkingBundleError::InvalidSignature,
            "{case}"
        );
    }
}

#[test]
fn a_prekey_signature_by_a_foreign_key_is_refused() {
    let identity = identity();
    let foreign = super::tests::identity();
    for which in 0..2 {
        let mut fields = fields_of(&identity);
        let foreign_signer = foreign.test_signer();
        if which == 0 {
            fields.signed_prekey_signature = sign_bytes(foreign_signer, &fields.signed_prekey);
        } else {
            fields.kyber_prekey_signature = sign_bytes(foreign_signer, &*fields.kyber_prekey);
        }
        let bytes = forge(&fields, identity.temporary_id().as_bytes(), &identity);
        assert_eq!(
            refused(&bytes),
            LinkingBundleError::InvalidSignature,
            "{which}"
        );
    }
}

#[test]
fn a_bundle_signed_under_another_domain_is_refused() {
    let identity = identity();
    let fields = fields_of(&identity);
    let mut other = INTRO_READ_DOMAIN.as_bytes().to_vec();
    other.extend_from_slice(identity.temporary_id().as_bytes());
    other.extend_from_slice(&fields.signed_part());
    let mut forged = fields.clone();
    forged.bundle_signature = sign_bytes(identity.test_signer(), &other);
    assert_eq!(
        refused(&*forged.encode().expect("encodes")),
        LinkingBundleError::InvalidSignature
    );
}

#[test]
fn a_bundle_signed_without_the_account_in_the_message_is_refused() {
    let identity = identity();
    let fields = fields_of(&identity);
    let mut bare = LINKING_BUNDLE_DOMAIN.as_bytes().to_vec();
    bare.extend_from_slice(&fields.signed_part());
    let mut forged = fields.clone();
    forged.bundle_signature = sign_bytes(identity.test_signer(), &bare);
    assert_eq!(
        refused(&*forged.encode().expect("encodes")),
        LinkingBundleError::InvalidSignature
    );
}

#[test]
fn a_non_canonical_scalar_is_refused_in_each_of_the_three_signatures() {
    let identity = identity();
    let bytes = bundle_bytes(&identity);
    let bundle = parse(&bytes);
    let key = identity.identity_public_key().serialize();
    let message = message(identity.temporary_id().as_bytes(), bundle.fields());
    let kyber = bundle.fields().kyber_prekey.to_vec();
    let signed_prekey = bundle.fields().signed_prekey.to_vec();
    for (at, signed) in [
        (BUNDLE_SIGNATURE_AT, message.as_slice()),
        (SIGNED_PREKEY_SIGNATURE_AT, signed_prekey.as_slice()),
        (KYBER_SIGNATURE_AT, kyber.as_slice()),
    ] {
        let original = signature_at(&bytes, at);
        let second_encoding = with_group_order_added(&original).expect("s < L");
        assert!(
            pigeon_keys::test_support::libsignal_accepts(&key, signed, &second_encoding),
            "control: libsignal alone accepts s + L at {at}"
        );
        let mut changed = bytes;
        changed[at..at + 64].copy_from_slice(&second_encoding);
        assert_eq!(
            refused(&changed),
            LinkingBundleError::InvalidSignature,
            "{at}"
        );
    }
}

#[test]
fn a_changed_signed_field_breaks_the_bundle_signature() {
    let bytes = bundle_bytes(&identity());
    // created_at, registration id, signed prekey id, Kyber prekey id, and a
    // byte of the Kyber key (the key is covered by its own signature too). The
    // byte is in the public seed at the end of the key (offset 176 + 1 + 1536
    // + 3): a flipped bit in a packed coefficient can leave the range 0..3329,
    // and the key form is refused before any signature is checked.
    for at in [1809, 70, 74, 175, 1716] {
        let mut changed = bytes;
        changed[at] ^= 0x01;
        assert_eq!(
            refused(&changed),
            LinkingBundleError::InvalidSignature,
            "{at}"
        );
    }
}

#[test]
fn a_swapped_device_key_breaks_the_bundle_signature() {
    let identity = identity();
    let other = super::tests::identity();
    let mut fields = fields_of(&identity);
    fields.device_auth_public_key = other.device_auth_public_key().serialize();
    // Signed prekey signatures still hold; the bundle signature (made over the
    // old device key) does not.
    let mut bytes = *fields.encode().expect("encodes");
    bytes[1817..].copy_from_slice(&bundle_bytes(&identity)[1817..]);
    assert_eq!(refused(&bytes), LinkingBundleError::InvalidSignature);
}

#[test]
fn the_fingerprint_is_a_hash_of_the_prefix_and_the_exact_bytes() {
    use sha2::{Digest as _, Sha256};
    let identity = identity();
    let verified = signed(&identity);
    let bytes = *verified.as_bytes();
    let mut hasher = Sha256::new();
    hasher.update(b"pigeon.linking-fingerprint.v1");
    hasher.update(bytes);
    let expected: [u8; 32] = hasher.finalize().into();
    let fingerprint = parse(&bytes).fingerprint();
    assert_eq!(fingerprint.as_bytes(), &expected);
    assert_eq!(verified.fingerprint(), fingerprint);
    let mut changed = bytes;
    changed[1880] ^= 1;
    assert_ne!(parse(&changed).fingerprint(), fingerprint);
}

#[test]
fn a_fingerprint_of_another_length_is_refused() {
    for length in [0, 31, 33] {
        assert_eq!(
            LinkingFingerprint::from_bytes(&vec![0; length]),
            Err(LinkingBundleError::Length)
        );
    }
    assert!(LinkingFingerprint::from_bytes(&[0; 32]).is_ok());
}

#[test]
fn the_code_check_accepts_the_bundle_the_code_names() {
    let identity = identity();
    let bytes = bundle_bytes(&identity);
    let verified = VerifiedLinkingBundle::verify_for_code(
        parse(&bytes),
        identity.temporary_id().as_bytes(),
        &parse(&bytes).fingerprint(),
    )
    .expect("the code names this bundle");
    assert_eq!(verified.as_bytes(), &bytes);
}

#[test]
fn a_bundle_of_another_identity_does_not_match_the_account_of_the_code() {
    // The hash mismatch of ADR 0025 §6 item 12: a perfectly signed bundle whose
    // key hashes to another account than the code's.
    let named = identity();
    let served = super::tests::identity();
    let served_bytes = bundle_bytes(&served);
    let error = VerifiedLinkingBundle::verify_for_code(
        parse(&served_bytes),
        named.temporary_id().as_bytes(),
        &parse(&served_bytes).fingerprint(),
    )
    .expect_err("another account");
    assert_eq!(error, LinkingBundleError::AccountMismatch);
}

#[test]
fn another_bundle_of_the_same_identity_does_not_match_the_fingerprint_of_the_code() {
    let identity = identity();
    let first = sign_linking_bundle(&identity, CREATED_AT_MS).expect("signed");
    let second = sign_linking_bundle(&identity, CREATED_AT_MS + 1).expect("signed");
    let error = VerifiedLinkingBundle::verify_for_code(
        parse(second.as_bytes()),
        identity.temporary_id().as_bytes(),
        &first.fingerprint(),
    )
    .expect_err("another bundle");
    assert_eq!(error, LinkingBundleError::FingerprintMismatch);
}

/// What a holder of the temporary identity key can sign: the same identity key
/// over a device key and prekeys of its own.
#[test]
fn a_bundle_with_foreign_prekeys_signed_by_the_same_identity_keeps_the_temporary_id_and_changes_the_fingerprint()
 {
    let identity = identity();
    let genuine = signed(&identity);
    let mut fields = fields_of(&super::tests::identity());
    fields.identity_public_key = identity.identity_public_key().serialize();
    fields.signed_prekey_signature = sign_bytes(identity.test_signer(), &fields.signed_prekey);
    fields.kyber_prekey_signature = sign_bytes(identity.test_signer(), &*fields.kyber_prekey);
    let bytes = forge(&fields, identity.temporary_id().as_bytes(), &identity);

    let second = VerifiedLinkingBundle::verify(parse(&bytes)).expect("verifies");

    assert_eq!(second.temporary_id(), genuine.temporary_id());
    assert_ne!(
        second.device_auth_public_key(),
        genuine.device_auth_public_key()
    );
    let own = fields_of(&identity);
    assert_ne!(fields.signed_prekey, own.signed_prekey);
    assert_ne!(fields.kyber_prekey, own.kyber_prekey);
    assert_ne!(second.fingerprint(), genuine.fingerprint());
}

#[test]
fn the_code_check_reports_the_fingerprint_before_any_key_work() {
    let mut bytes = bundle_bytes(&identity());
    bytes[2] ^= 0x01; // damages the identity key
    let error = VerifiedLinkingBundle::verify_for_code(
        parse(&bytes),
        &[0; 32],
        &LinkingFingerprint::from_bytes(&[7; 32]).expect("32 bytes"),
    )
    .expect_err("refused");
    assert_eq!(error, LinkingBundleError::FingerprintMismatch);
}

#[test]
fn the_witness_names_the_temporary_queue_and_the_constant_device_id() {
    use crate::intro_queue_key::intro_queue_key;
    let identity = identity();
    let verified = sign_linking_bundle(&identity, CREATED_AT_MS).expect("signed");
    assert_eq!(verified.device_id().get(), 1);
    assert_eq!(
        verified.intro_queue_key(),
        intro_queue_key(identity.temporary_id().as_bytes(), 1)
    );
    assert_eq!(verified.to_wire().as_bytes(), verified.as_bytes());
    assert_eq!(
        verified.device_auth_public_key(),
        identity.device_auth_public_key()
    );
    assert_eq!(verified.registration_id(), identity.registration_id());
}
