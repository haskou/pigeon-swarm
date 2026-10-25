// SPDX-License-Identifier: AGPL-3.0-only
//! The secret values of `TemporaryIdentity`: wiped, independent, drawn fresh.

use super::*;
use crate::clock::tests::{FixedClock, clock_at_millis};
use crate::registration_id::RegistrationId;
use std::time::UNIX_EPOCH;

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

fn identity() -> TemporaryIdentity {
    TemporaryIdentity::generate(&clock_at_millis(1_761_300_000_000)).expect("identity")
}

/// The `ZeroizeOnDrop` marker on `TemporaryIdentity` is hand-written, so this
/// test binds each secret field to its type (ADR 0025 §2.1): if a field stops
/// being a wiped holder (for example a libsignal `PrivateKey`, which is `Copy`
/// and never wiped) this does not compile. The destructuring below names every
/// field and has no `..`, so a field added later must be classified here.
#[test]
fn temporary_identity_secret_fields_are_zeroize_on_drop() {
    const _: fn(TemporaryIdentity) -> Secret<[u8; IDENTITY_SCALAR_LEN]> =
        |temporary| temporary.identity_scalar;
    const _: fn(TemporaryIdentity) -> DeviceAuthKey = |temporary| temporary.device_key;
    const _: fn(TemporaryIdentity) -> SignedPrekeySecret = |temporary| temporary.signed_prekey;
    const _: fn(TemporaryIdentity) -> KyberPrekeySecret = |temporary| temporary.kyber_prekey;
    const _: fn(TemporaryIdentity) -> Secret<[u8; LINKING_NONCE_BYTES]> =
        |temporary| temporary.nonce;
    const _: fn(TemporaryIdentity) = |temporary| {
        let TemporaryIdentity {
            identity_scalar: _,
            device_key: _,
            signed_prekey: _,
            kyber_prekey: _,
            nonce: _,
            template: _,
            identity_public_key: _,
            device_public_key: _,
        } = temporary;
    };
    assert_zeroize_on_drop::<Secret<[u8; IDENTITY_SCALAR_LEN]>>();
    assert_zeroize_on_drop::<DeviceAuthKey>();
    assert_zeroize_on_drop::<SignedPrekeySecret>();
    assert_zeroize_on_drop::<KyberPrekeySecret>();
    assert_zeroize_on_drop::<Secret<[u8; LINKING_NONCE_BYTES]>>();
    assert_zeroize_on_drop::<TemporaryIdentity>();
}

#[test]
fn the_secret_values_are_heap_blocks_of_the_documented_lengths() {
    assert_eq!(IDENTITY_SCALAR_LEN, 32);
    assert_eq!(LINKING_NONCE_BYTES, 16);
    let temporary = identity();
    assert_eq!(temporary.identity_scalar.expose().len(), 32);
    assert_eq!(temporary.nonce.expose().len(), 16);
    assert_eq!(size_of::<Secret<[u8; 32]>>(), size_of::<usize>());
}

#[test]
fn two_invitations_share_no_key_nonce_or_account() {
    let (first, second) = (identity(), identity());
    assert_ne!(first.identity_public_key(), second.identity_public_key());
    assert_ne!(
        first.device_auth_public_key(),
        second.device_auth_public_key()
    );
    assert_ne!(first.account_id(), second.account_id());
    assert_ne!(
        first.identity_scalar.expose(),
        second.identity_scalar.expose()
    );
    assert_ne!(first.nonce.expose(), second.nonce.expose());
    assert_ne!(
        first.device_auth_public_key().serialize(),
        first.identity_public_key().serialize(),
        "the device key and the identity key are different keys"
    );
}

#[test]
fn the_account_is_derived_from_the_identity_key() {
    let temporary = identity();
    assert_eq!(
        temporary.account_id(),
        AccountId::of(temporary.identity_public_key())
    );
}

#[test]
fn the_public_identity_key_is_the_public_half_of_the_scalar() {
    let temporary = identity();
    let derived = temporary
        .test_signer()
        .expect("signer")
        .public_key()
        .expect("public");
    assert_eq!(
        IdentityPublicKey::from_libsignal(&derived).expect("canonical"),
        *temporary.identity_public_key()
    );
}

#[test]
fn the_registration_id_is_in_range() {
    for _ in 0..8 {
        assert!((1..=0x3FFC).contains(&identity().registration_id().get()));
    }
    assert_eq!(
        RegistrationId::new(0x3FFC).map(RegistrationId::get),
        Ok(0x3FFC)
    );
}

#[test]
fn the_prekey_ids_are_in_the_prekey_range() {
    for _ in 0..8 {
        let temporary = identity();
        assert!((1..=MAX_PREKEY_ID).contains(&temporary.signed_prekey_id()));
        assert!((1..=MAX_PREKEY_ID).contains(&temporary.kyber_prekey_id()));
    }
}

#[test]
fn the_nonce_matches_only_itself() {
    let temporary = identity();
    let nonce = temporary.with_nonce(|nonce| *nonce);
    assert!(temporary.nonce_matches(&nonce));
    let mut other = nonce;
    other[15] ^= 1;
    assert!(!temporary.nonce_matches(&other));
    assert!(!temporary.nonce_matches(&nonce[..15]));
    assert!(!temporary.nonce_matches(&[nonce.as_slice(), &[0]].concat()));
    assert!(!temporary.nonce_matches(&[]));
}

#[test]
fn a_clock_before_the_epoch_stops_generation() {
    let clock = FixedClock(UNIX_EPOCH - std::time::Duration::from_secs(1));
    assert!(matches!(
        TemporaryIdentity::generate(&clock),
        Err(LinkingBundleError::ClockBeforeEpoch)
    ));
}

#[test]
fn the_prekey_signatures_in_the_template_verify_under_the_identity_key() {
    let temporary = identity();
    let key = temporary.identity_public_key().to_libsignal().expect("key");
    assert!(key.verify_signature(
        &temporary.template.signed_prekey,
        &temporary.template.signed_prekey_signature
    ));
    assert!(key.verify_signature(
        &*temporary.template.kyber_prekey,
        &temporary.template.kyber_prekey_signature
    ));
}

#[test]
fn the_device_key_does_not_verify_the_bundle_signature() {
    // The identity key signs the bundle; the device key does not (ADR 0025
    // §2.3: possession of the device key is proven at every `ReadIntro` and
    // `CloseLinking`, not at publish time).
    use crate::device_auth::DeviceAuthSignature;
    let temporary = identity();
    let verified = sign_linking_bundle(&temporary, 5).expect("signed");
    let message = signed_message(&temporary.account_id(), &fields_of_bundle(&verified));
    let signature =
        DeviceAuthSignature::from_bytes(&verified.as_bytes()[1817..]).expect("64 bytes");
    assert!(
        temporary
            .device_auth_public_key()
            .verify(&message, &signature)
            .is_err()
    );
}

fn fields_of_bundle(bundle: &VerifiedLinkingBundle) -> Fields {
    LinkingBundle::parse(bundle.as_bytes())
        .expect("parses")
        .fields()
        .clone()
}
