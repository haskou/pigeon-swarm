// SPDX-License-Identifier: AGPL-3.0-only
//! The secret values of `TemporaryIdentity`: wiped, independent, drawn fresh.

use super::*;
use crate::clock::tests::{FixedClock, clock_at_millis};
use crate::device::DeviceId;
use crate::prekeys::OneTimePrekeySecret;
use crate::registration_id::RegistrationId;
use std::time::UNIX_EPOCH;

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

fn identity() -> TemporaryIdentity {
    TemporaryIdentity::generate(&clock_at_millis(1_761_300_000_000)).expect("identity")
}

/// The `ZeroizeOnDrop` marker on `TemporaryIdentity` is hand-written, so this
/// test binds each secret field to its type (ADR 0025 §2.1): if a field stops
/// being a wiped holder (for example a libsignal `PrivateKey`, which is `Copy`
/// and never wiped) this does not compile. The destructurings below name every
/// field of `TemporaryIdentity` and of the prekey set it holds and have no
/// `..`, so a field added later must be classified here. `PrivatePrekeys` has
/// no marker of its own: each of its secret fields is bound instead, and its
/// two other fields are public numbers.
#[test]
fn temporary_identity_secret_fields_are_zeroize_on_drop() {
    const _: fn(TemporaryIdentity) -> IdentityPrivateKey = |temporary| temporary.identity;
    const _: fn(TemporaryIdentity) -> DeviceAuthKey = |temporary| temporary.device_key;
    const _: fn(TemporaryIdentity) -> PrivatePrekeys = |temporary| temporary.prekeys;
    const _: fn(PrivatePrekeys) -> Vec<OneTimePrekeySecret> = |prekeys| prekeys.one_time;
    const _: fn(PrivatePrekeys) -> SignedPrekeySecret = |prekeys| prekeys.signed;
    const _: fn(PrivatePrekeys) -> KyberPrekeySecret = |prekeys| prekeys.kyber;
    const _: fn(PrivatePrekeys) -> (u32, DeviceId) =
        |prekeys| (prekeys.registration_id, prekeys.device_id);
    const _: fn(TemporaryIdentity) -> Secret<[u8; LINKING_NONCE_BYTES]> =
        |temporary| temporary.nonce;
    const _: fn(TemporaryIdentity) = |temporary| {
        let TemporaryIdentity {
            identity: _,
            device_key: _,
            prekeys:
                PrivatePrekeys {
                    registration_id: _,
                    device_id: _,
                    one_time: _,
                    signed: _,
                    kyber: _,
                },
            nonce: _,
            template: _,
            identity_public_key: _,
            device_public_key: _,
        } = temporary;
    };
    assert_zeroize_on_drop::<IdentityPrivateKey>();
    assert_zeroize_on_drop::<DeviceAuthKey>();
    assert_zeroize_on_drop::<Vec<OneTimePrekeySecret>>();
    assert_zeroize_on_drop::<SignedPrekeySecret>();
    assert_zeroize_on_drop::<KyberPrekeySecret>();
    assert_zeroize_on_drop::<Secret<[u8; LINKING_NONCE_BYTES]>>();
    assert_zeroize_on_drop::<TemporaryIdentity>();
}

#[test]
fn the_temporary_prekey_set_is_device_one_without_a_one_time_prekey() {
    let temporary = identity();
    assert_eq!(temporary.prekeys.device_id, LINKING_DEVICE);
    assert_eq!(
        temporary.prekeys.registration_id,
        temporary.registration_id().get()
    );
    assert!(temporary.prekeys.one_time.is_empty());
}

#[test]
fn the_nonce_is_a_heap_block_of_the_documented_length() {
    assert_eq!(LINKING_NONCE_BYTES, 16);
    let temporary = identity();
    assert_eq!(temporary.nonce.expose().len(), 16);
    assert_eq!(size_of::<Secret<[u8; 16]>>(), size_of::<usize>());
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
