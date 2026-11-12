// SPDX-License-Identifier: AGPL-3.0-only
//! Canaries on libsignal's key handling (ADR 0001 sections 2.6 and 2.9). They name
//! libsignal's key types as the oracle, so they live in the key adapter (PS-785);
//! the same facts moved here from `tests/identity_vectors.rs`.
//!
//! If upstream ever changes one of these facts, the ADR is revisited. The
//! canonical validation stays either way.

use libsignal_protocol::{IdentityKeyPair, PrivateKey, PublicKey};
use proptest::prelude::*;

use crate::error::IdentityKeyError;
use crate::identity::IdentityPublicKey;
use crate::random::AbortingRng;

#[test]
fn libsignal_hazards_are_still_true() {
    fn assert_copy<T: Copy>() {}
    assert_copy::<PrivateKey>();
    assert_copy::<IdentityKeyPair>();
}

/// libsignal reads the alias, tolerates trailing bytes and verifies one `XEdDSA`
/// signature under both encodings.
#[test]
fn libsignal_accepts_noncanonical_keys_still_true() {
    let private = PrivateKey::deserialize(&[0x2a; 32]).expect("32 bytes");
    let public = private.public_key().expect("public key");
    let canonical = public.serialize();
    let mut alias = canonical.to_vec();
    alias[32] |= 0x80;
    let mut trailing = canonical.to_vec();
    trailing.push(0);

    assert!(PublicKey::deserialize(&alias).is_ok(), "alias is read");
    assert!(
        PublicKey::deserialize(&trailing).is_ok(),
        "trailing byte tolerated"
    );

    let message = b"canary";
    let signature = private
        .calculate_signature(message, &mut AbortingRng)
        .expect("sign");
    let alias_key = PublicKey::deserialize(&alias).expect("alias");
    assert!(public.verify_signature(message, &signature));
    assert!(
        alias_key.verify_signature(message, &signature),
        "same signature, both encodings"
    );
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Every honest key (a base-point multiple) is accepted, and its bit-255
    /// alias is not, so the generator of the one-value-one-encoding property of
    /// `tests/it/identity_vectors.rs` is not vacuous.
    #[test]
    fn every_honest_key_is_accepted_and_its_alias_is_not(scalar in prop::array::uniform32(any::<u8>())) {
        let private = PrivateKey::deserialize(&scalar).expect("32 bytes");
        let public = private.public_key().expect("public key").serialize();
        prop_assert!(IdentityPublicKey::from_serialized(&public).is_ok());
        let mut aliased = public.to_vec();
        aliased[32] |= 0x80;
        prop_assert_eq!(
            IdentityPublicKey::from_serialized(&aliased).err(),
            Some(IdentityKeyError::NotCanonical)
        );
    }
}
