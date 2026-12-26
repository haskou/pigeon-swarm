// SPDX-License-Identifier: AGPL-3.0-only
//! Device authentication key: `XEdDSA` sign and verify, with real libsignal
//! crypto.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey, DeviceAuthSignature};
use pigeon_crypto::error::{CryptoError, IdentityKeyError};
use pigeon_proto::mailbox_v1::INTRO_READ_DOMAIN;
use pigeon_proto::session_binding::SESSION_BINDING_DOMAIN;
use support::{from_hex, hex};

fn new_key() -> DeviceAuthKey {
    DeviceAuthKey::generate_for_tests().expect("random source")
}

#[test]
fn a_signature_verifies_under_the_matching_public_key() {
    let key = new_key();
    let public = key.public_key().expect("public key");
    let signature = key
        .sign_for_tests(SESSION_BINDING_DOMAIN, b"mailbox challenge")
        .expect("signs");
    assert_eq!(
        public.verify(SESSION_BINDING_DOMAIN, b"mailbox challenge", &signature),
        Ok(())
    );
}

#[test]
fn a_signature_does_not_verify_over_another_message() {
    let key = new_key();
    let public = key.public_key().expect("public key");
    let signature = key
        .sign_for_tests(SESSION_BINDING_DOMAIN, b"challenge one")
        .expect("signs");
    assert_eq!(
        public.verify(SESSION_BINDING_DOMAIN, b"challenge two", &signature),
        Err(CryptoError::InvalidSignature)
    );
}

#[test]
fn a_signature_does_not_verify_under_another_domain() {
    let key = new_key();
    let public = key.public_key().expect("public key");
    let signature = key
        .sign_for_tests(SESSION_BINDING_DOMAIN, b"challenge")
        .expect("signs");
    assert_eq!(
        public.verify(INTRO_READ_DOMAIN, b"challenge", &signature),
        Err(CryptoError::InvalidSignature)
    );
}

/// The signed bytes are the domain, then the fields, and nothing between them.
#[test]
fn the_signed_message_is_the_domain_then_the_fields() {
    let key = new_key();
    let signature = key
        .sign_for_tests(SESSION_BINDING_DOMAIN, b"challenge")
        .expect("signs");
    assert!(pigeon_keys::test_support::libsignal_accepts(
        &key.public_key().expect("public key").serialize(),
        &[b"pigeon.session-binding.v1".as_slice(), b"challenge"].concat(),
        signature.as_bytes()
    ));
}

#[test]
fn a_signature_does_not_verify_under_another_devices_key() {
    let signature = new_key()
        .sign_for_tests(SESSION_BINDING_DOMAIN, b"challenge")
        .expect("signs");
    let other = new_key().public_key().expect("public key");
    assert_eq!(
        other.verify(SESSION_BINDING_DOMAIN, b"challenge", &signature),
        Err(CryptoError::InvalidSignature)
    );
}

#[test]
fn a_flipped_signature_bit_does_not_verify() {
    let key = new_key();
    let public = key.public_key().expect("public key");
    let signature = key
        .sign_for_tests(SESSION_BINDING_DOMAIN, b"challenge")
        .expect("signs");
    for position in [0, 31, 32, 63] {
        let mut bytes = *signature.as_bytes();
        bytes[position] ^= 0x01;
        let corrupted = DeviceAuthSignature::from_bytes(&bytes).expect("64 bytes");
        assert_eq!(
            public.verify(SESSION_BINDING_DOMAIN, b"challenge", &corrupted),
            Err(CryptoError::InvalidSignature),
            "bit flipped in byte {position}"
        );
    }
}

#[test]
fn signatures_are_randomized_but_both_verify() {
    let key = new_key();
    let public = key.public_key().expect("public key");
    let first = key
        .sign_for_tests(SESSION_BINDING_DOMAIN, b"same message")
        .expect("signs");
    let second = key
        .sign_for_tests(SESSION_BINDING_DOMAIN, b"same message")
        .expect("signs");
    assert_ne!(first, second, "XEdDSA draws fresh randomness per signature");
    assert_eq!(
        public.verify(SESSION_BINDING_DOMAIN, b"same message", &first),
        Ok(())
    );
    assert_eq!(
        public.verify(SESSION_BINDING_DOMAIN, b"same message", &second),
        Ok(())
    );
}

#[test]
fn empty_fields_can_be_signed() {
    let key = new_key();
    let signature = key
        .sign_for_tests(SESSION_BINDING_DOMAIN, &[])
        .expect("signs");
    assert_eq!(
        key.public_key()
            .expect("public key")
            .verify(SESSION_BINDING_DOMAIN, &[], &signature),
        Ok(())
    );
}

#[test]
fn signatures_must_be_exactly_64_bytes() {
    for length in [0, 1, 63, 65, 128] {
        assert_eq!(
            DeviceAuthSignature::from_bytes(&vec![0; length]).err(),
            Some(CryptoError::InvalidSignature),
            "length {length}"
        );
    }
}

#[test]
fn the_public_key_survives_serialization_and_still_verifies() {
    let key = new_key();
    let public = key.public_key().expect("public key");
    let bytes = public.serialize();
    assert_eq!(bytes.len(), 33);
    assert_eq!(bytes[0], 0x05);

    let received = DeviceAuthPublicKey::from_serialized(&bytes).expect("canonical");
    let signature = key
        .sign_for_tests(SESSION_BINDING_DOMAIN, b"challenge")
        .expect("signs");
    assert_eq!(
        received.verify(SESSION_BINDING_DOMAIN, b"challenge", &signature),
        Ok(())
    );
}

#[test]
fn device_public_keys_obey_the_canonical_form_rules() {
    let honest = new_key().public_key().expect("public key").serialize();
    let mut aliased = honest;
    aliased[32] |= 0x80;
    let mut wrong_type = honest;
    wrong_type[0] = 0x04;
    let mut trailing = honest.to_vec();
    trailing.push(0);
    // ADR 0001 section 2.9 test data: u = 9 + p, a second encoding of the base point.
    let base_point_alias =
        from_hex("05f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");

    assert_eq!(
        DeviceAuthPublicKey::from_serialized(&aliased).err(),
        Some(IdentityKeyError::NotCanonical)
    );
    assert_eq!(
        DeviceAuthPublicKey::from_serialized(&wrong_type).err(),
        Some(IdentityKeyError::BadType)
    );
    assert_eq!(
        DeviceAuthPublicKey::from_serialized(&trailing).err(),
        Some(IdentityKeyError::BadLength)
    );
    assert_eq!(
        DeviceAuthPublicKey::from_serialized(&base_point_alias).err(),
        Some(IdentityKeyError::NotCanonical)
    );
}

#[test]
fn generated_keys_are_independent() {
    let first = new_key().public_key().expect("public key");
    let second = new_key().public_key().expect("public key");
    assert_ne!(hex(&first.serialize()), hex(&second.serialize()));
}
