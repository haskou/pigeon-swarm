// SPDX-License-Identifier: AGPL-3.0-only
//! The secret values of `TemporaryIdentity`: wiped, independent, drawn fresh.

use super::*;
use crate::clock::tests::{FixedClock, clock_at_millis};
use crate::device::DeviceId;
use crate::prekeys::OneTimePrekeySecret;
use crate::registration_id::RegistrationId;
use crate::test_support::assert_zeroize_on_drop;
use std::time::UNIX_EPOCH;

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
    /// The secret fields of `TemporaryIdentity`, in declaration order.
    type IdentitySecrets = (
        IdentityPrivateKey,
        TemporaryDeviceAuthKey,
        PrivatePrekeys,
        Secret<[u8; LINKING_NONCE_BYTES]>,
    );
    /// Every field of `PrivatePrekeys`, in declaration order.
    type PrekeyFields = (
        u32,
        DeviceId,
        Vec<OneTimePrekeySecret>,
        SignedPrekeySecret,
        KyberPrekeySecret,
    );
    const _: fn(TemporaryIdentity) -> IdentitySecrets =
        |TemporaryIdentity {
             identity,
             device_key,
             prekeys,
             nonce,
             template: _,
             identity_public_key: _,
             device_public_key: _,
             seen_base_keys: _,
         }| (identity, device_key, prekeys, nonce);
    const _: fn(PrivatePrekeys) -> PrekeyFields =
        |PrivatePrekeys {
             registration_id,
             device_id,
             one_time,
             signed,
             kyber,
             retired: _,
         }| (registration_id, device_id, one_time, signed, kyber);
    assert_zeroize_on_drop::<IdentityPrivateKey>();
    assert_zeroize_on_drop::<TemporaryDeviceAuthKey>();
    assert_zeroize_on_drop::<Vec<OneTimePrekeySecret>>();
    assert_zeroize_on_drop::<SignedPrekeySecret>();
    assert_zeroize_on_drop::<KyberPrekeySecret>();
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
fn the_nonce_is_a_locked_block_of_the_documented_length() {
    assert_eq!(LINKING_NONCE_BYTES, 16);
    let temporary = identity();
    assert_eq!(temporary.nonce.expose().len(), 16);
}

#[test]
fn two_invitations_share_no_key_nonce_or_account() {
    let (first, second) = (identity(), identity());
    assert_ne!(first.identity_public_key(), second.identity_public_key());
    assert_ne!(
        first.device_auth_public_key(),
        second.device_auth_public_key()
    );
    assert_ne!(first.temporary_id(), second.temporary_id());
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
        temporary.temporary_id(),
        LinkingTemporaryId::of(temporary.identity_public_key())
    );
}

#[test]
fn the_public_identity_key_is_the_public_half_of_the_scalar() {
    let temporary = identity();
    let derived = temporary.test_signer().public_key().expect("public");
    assert_eq!(
        IdentityPublicKey::from_curve_key(derived),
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
    let key = temporary.identity_public_key();
    assert!(key.verify_xeddsa(
        &temporary.template.signed_prekey,
        &temporary.template.signed_prekey_signature
    ));
    assert!(key.verify_xeddsa(
        &*temporary.template.kyber_prekey,
        &temporary.template.kyber_prekey_signature
    ));
}

#[test]
fn the_device_key_does_not_verify_the_bundle_signature() {
    // The identity key signs the bundle; the device key does not (ADR 0025
    // §2.3: possession of the device key is proven at every `ReadIntro` and
    // `CloseLinking`, not at publish time).
    use crate::dual_signature::classical_signature_holds;
    let temporary = identity();
    let verified = sign_linking_bundle(&temporary, 5).expect("signed");
    let fields = signed_fields(&temporary.temporary_id(), &fields_of_bundle(&verified));
    let signature = verified.as_bytes()[1817..].try_into().expect("64 bytes");
    let device_key = temporary.device_auth_public_key().serialize();
    let as_identity = IdentityPublicKey::from_serialized(&device_key).expect("canonical");
    for (key, holds) in [
        (temporary.identity_public_key(), true),
        (&as_identity, false),
    ] {
        assert_eq!(
            classical_signature_holds(key, LINKING_BUNDLE_DOMAIN, &fields, signature),
            holds
        );
    }
}

fn fields_of_bundle(bundle: &VerifiedLinkingBundle) -> Fields {
    LinkingBundle::parse(bundle.as_bytes())
        .expect("parses")
        .fields()
        .clone()
}
