// SPDX-License-Identifier: AGPL-3.0-only
//! The device bundle signer and verifier (ADR 0014 sections 2.4 to 2.6) with
//! real libsignal prekeys, real device keys and real signed `DeviceList`s.

use super::*;
use crate::clock::tests::clock_at_millis;
use crate::identity_records::device_list::DeviceSet;
use crate::prekeys::generate_static_prekeys_with_registration_id;
use crate::random::AbortingRng;
use crate::registration_id::RegistrationId;
use crate::test_directory::{SEED_V1, SEED_V2, TestAccount, device, public, set_of};
use pigeon_keys::test_support::{real_kyber1024_pair_bytes, with_group_order_added};

struct Fixture {
    alice: TestAccount,
    device_key: DeviceAuthKey,
    devices: DeviceSet,
    bundle: PublicBundle,
}

impl Fixture {
    /// Alice's device 1, active, with a fresh static bundle.
    fn new() -> Self {
        let alice = TestAccount::of(SEED_V1);
        let device_key = DeviceAuthKey::generate_for_tests().expect("random");
        let devices = set_of(&[(1, &device_key)]);
        let (bundle, _) = generate_static_prekeys_with_registration_id(
            &alice.identity,
            device(1),
            RegistrationId::generate(),
            &clock_at_millis(1),
        )
        .expect("prekeys");
        Self {
            alice,
            device_key,
            devices,
            bundle,
        }
    }

    fn signed(&self, version: u64) -> DeviceBundle {
        sign_device_bundle(&self.device_key, &self.alice.keys(), version, &self.bundle)
            .expect("signed")
    }

    fn active(&self) -> RemoteDevice {
        self.alice.active_device(&self.devices, 1)
    }

    fn verify(&self, bundle: &DeviceBundle) -> Result<VerifiedDeviceBundle, DirectoryError> {
        VerifiedDeviceBundle::verify(bundle, &self.alice.keys(), &self.active())
    }

    /// `bundle` signed again by the fixture's device key after a change, so
    /// only the changed part can fail.
    fn re_signed(&self, mut bundle: DeviceBundle) -> DeviceBundle {
        bundle.signature = *self
            .device_key
            .sign(DEVICE_BUNDLE_DOMAIN, &bundle.signed_fields())
            .expect("sign")
            .as_bytes();
        bundle
    }
}

#[test]
fn a_signed_bundle_verifies_for_the_active_device_and_survives_its_encoding() {
    let fixture = Fixture::new();
    let bundle = fixture.signed(3);
    let decoded = DeviceBundle::decode(&bundle.encode().expect("encodes")).expect("decodes");
    assert_eq!(decoded, bundle);
    let verified = fixture.verify(&decoded).expect("verifies");
    assert_eq!(verified.version(), 3);
    assert_eq!(verified.device(), &fixture.active());
    assert_eq!(
        bundle.account_id,
        *fixture.alice.keys().account_id().as_bytes()
    );
    assert_eq!(
        bundle.device_auth_public_key,
        public(&fixture.device_key).serialize()
    );
}

#[test]
fn the_signer_leaves_the_one_time_prekey_out() {
    let fixture = Fixture::new();
    let (with_one_time, _) = crate::prekeys::generate_prekeys_with_registration_id(
        &fixture.alice.identity,
        device(1),
        RegistrationId::generate(),
        &clock_at_millis(1),
    )
    .expect("prekeys");
    let bundle = sign_device_bundle(
        &fixture.device_key,
        &fixture.alice.keys(),
        1,
        &with_one_time,
    )
    .expect("signed");
    let verified = fixture.verify(&bundle).expect("verifies");
    assert!(
        !verified
            .public_bundle(None)
            .expect("bundle")
            .has_one_time_prekey()
    );
}

#[test]
fn a_bundle_of_the_revoked_holder_of_a_reused_id_is_refused() {
    let fixture = Fixture::new();
    let new_holder = DeviceAuthKey::generate_for_tests().expect("random");
    let mut devices = fixture.devices.clone();
    devices
        .revoke(&public(&fixture.device_key))
        .expect("revoked");
    devices
        .add(device(1), public(&new_holder))
        .expect("id reused");
    let active = fixture.alice.active_device(&devices, 1);
    assert_eq!(active.key(), &public(&new_holder));
    // The old holder still has the identity's prekey signatures; its own key
    // signature is what gives it away.
    assert_eq!(
        VerifiedDeviceBundle::verify(&fixture.signed(9), &fixture.alice.keys(), &active).err(),
        Some(DirectoryError::DeviceNotActive)
    );
}

#[test]
fn a_bundle_signed_by_another_key_under_the_active_key_field_is_refused() {
    let fixture = Fixture::new();
    let mallory = DeviceAuthKey::generate_for_tests().expect("random");
    let mut bundle = fixture.signed(1);
    bundle.signature = *mallory
        .sign(DEVICE_BUNDLE_DOMAIN, &bundle.signed_fields())
        .expect("sign")
        .as_bytes();
    assert_eq!(
        fixture.verify(&bundle).err(),
        Some(DirectoryError::InvalidSignature)
    );
}

#[test]
fn a_bundle_for_another_device_id_is_refused() {
    let fixture = Fixture::new();
    let mut bundle = fixture.signed(1);
    bundle.device_id = 2;
    let bundle = fixture.re_signed(bundle);
    assert_eq!(
        fixture.verify(&bundle).err(),
        Some(DirectoryError::DeviceNotActive)
    );
}

#[test]
fn a_bundle_of_another_account_or_identity_key_is_refused() {
    let fixture = Fixture::new();
    let bob = TestAccount::of(SEED_V2);
    // The whole bundle is Bob's, checked against Alice's keys.
    let (bobs, _) = generate_static_prekeys_with_registration_id(
        &bob.identity,
        device(1),
        RegistrationId::generate(),
        &clock_at_millis(1),
    )
    .expect("prekeys");
    // The signer refuses a bundle whose identity key is not its own account's.
    assert_eq!(
        sign_device_bundle(&fixture.device_key, &fixture.alice.keys(), 1, &bobs).err(),
        Some(DirectoryError::WrongAccount)
    );
    let bobs = sign_device_bundle(&fixture.device_key, &bob.keys(), 1, &bobs).expect("signed");
    assert_eq!(
        fixture.verify(&bobs).err(),
        Some(DirectoryError::WrongAccount)
    );
    // Alice's account id with Bob's identity key.
    let mut swapped = fixture.signed(1);
    swapped.identity_public_key = bobs.identity_public_key;
    assert_eq!(
        fixture.verify(&fixture.re_signed(swapped)).err(),
        Some(DirectoryError::WrongAccount)
    );
    // A device of Bob's list, for Alice's bundle.
    let bobs_device = bob.active_device(&fixture.devices, 1);
    assert_eq!(
        VerifiedDeviceBundle::verify(&fixture.signed(1), &fixture.alice.keys(), &bobs_device).err(),
        Some(DirectoryError::WrongAccount)
    );
}

#[test]
fn every_signed_field_is_covered_by_the_device_signature() {
    type Change = fn(&mut DeviceBundle);
    let fixture = Fixture::new();
    // The Kyber key bytes are left out: a flipped bit may make a coefficient
    // reach the modulus, which the key check refuses first (InvalidKey).
    let changes: [(&str, Change); 6] = [
        ("version", |b| b.version += 1),
        ("registration id", |b| b.registration_id ^= 1),
        ("signed prekey id", |b| b.signed_prekey.id ^= 1),
        ("signed prekey signature", |b| {
            b.signed_prekey.signature[0] ^= 1;
        }),
        ("kyber prekey id", |b| b.kyber_prekey.id ^= 1),
        ("kyber prekey signature", |b| {
            b.kyber_prekey.signature[0] ^= 1;
        }),
    ];
    for (name, change) in changes {
        let mut bundle = fixture.signed(1);
        change(&mut bundle);
        assert_eq!(
            fixture.verify(&bundle).err(),
            Some(DirectoryError::InvalidSignature),
            "{name}"
        );
    }
}

#[test]
fn a_forged_prekey_signature_is_refused_even_when_the_device_key_signed_it() {
    let fixture = Fixture::new();
    let mut signed = fixture.signed(1);
    signed.signed_prekey.signature[5] ^= 1;
    let mut kyber = fixture.signed(1);
    kyber.kyber_prekey.signature[5] ^= 1;
    for (name, bundle) in [("signed", signed), ("kyber", kyber)] {
        assert_eq!(
            fixture.verify(&fixture.re_signed(bundle)).err(),
            Some(DirectoryError::InvalidSignature),
            "{name}"
        );
    }
}

#[test]
fn a_signature_with_the_group_order_added_is_refused_on_the_bundle_and_on_a_prekey() {
    let fixture = Fixture::new();
    let mut bundle = fixture.signed(1);
    bundle.signature = with_group_order_added(&bundle.signature).expect("s < L");
    assert_eq!(
        fixture.verify(&bundle).err(),
        Some(DirectoryError::InvalidSignature)
    );
    let mut prekey = fixture.signed(1);
    prekey.signed_prekey.signature =
        with_group_order_added(&prekey.signed_prekey.signature).expect("s < L");
    let identity = fixture.alice.keys().identity_public_key().serialize();
    assert!(pigeon_keys::test_support::libsignal_accepts(
        &identity,
        &prekey.signed_prekey.public_key,
        &prekey.signed_prekey.signature
    ));
    assert_eq!(
        fixture.verify(&fixture.re_signed(prekey)).err(),
        Some(DirectoryError::InvalidSignature)
    );
}

#[test]
fn a_key_that_is_not_canonical_is_refused() {
    type Change = fn(&mut DeviceBundle);
    let fixture = Fixture::new();
    let changes: [(&str, Change); 3] = [
        ("identity", |b| b.identity_public_key[32] |= 0x80),
        ("device", |b| b.device_auth_public_key[32] |= 0x80),
        ("signed prekey", |b| b.signed_prekey.public_key[32] |= 0x80),
    ];
    for (name, change) in changes {
        let mut bundle = fixture.signed(1);
        change(&mut bundle);
        assert_eq!(
            fixture.verify(&bundle).err(),
            Some(DirectoryError::InvalidKey),
            "{name}"
        );
    }
}

#[test]
fn values_that_break_a_structural_rule_are_refused_by_the_verifier() {
    let fixture = Fixture::new();
    let mut bundle = fixture.signed(1);
    bundle.device_id = 0;
    assert_eq!(
        fixture.verify(&bundle).err(),
        Some(DirectoryError::Encoding(
            pigeon_proto::directory::DirectoryEncodingError::InvalidDeviceId(0)
        ))
    );
    let mut bundle = fixture.signed(1);
    bundle.kyber_prekey.public_key[0] = 0x05;
    assert!(matches!(
        fixture.verify(&bundle),
        Err(DirectoryError::Encoding(_))
    ));
}

/// ADR 0012 section 4 row PQ-15, the directory entry point: a real round-3
/// `Kyber1024` prekey that the identity signed, in a bundle the active device
/// key signed, is refused by the structure step, before any signature.
#[test]
fn a_bundle_with_a_signed_kyber1024_prekey_is_refused_as_an_invalid_kyber_key_type() {
    let fixture = Fixture::new();
    let mut bundle = fixture.signed(1);
    assert_eq!(bundle.kyber_prekey.public_key[0], 0x0A);
    let (kyber1024, _) = real_kyber1024_pair_bytes(&mut AbortingRng);
    bundle.kyber_prekey.public_key.copy_from_slice(&kyber1024);
    bundle.kyber_prekey.signature = fixture
        .alice
        .identity
        .curve_key()
        .sign(&kyber1024, &mut AbortingRng)
        .expect("sign");
    let bundle = fixture.re_signed(bundle);
    assert_eq!(
        fixture.verify(&bundle).err(),
        Some(DirectoryError::Encoding(
            pigeon_proto::directory::DirectoryEncodingError::InvalidKyberKeyType(0x08)
        ))
    );
}

#[test]
fn the_public_bundle_takes_an_optional_one_time_prekey_and_keeps_the_device_key() {
    let fixture = Fixture::new();
    let verified = fixture.verify(&fixture.signed(1)).expect("verifies");
    let without = verified.public_bundle(None).expect("bundle");
    assert!(!without.has_one_time_prekey());
    assert_eq!(without.device_key(), Some(&public(&fixture.device_key)));
    assert_eq!(
        without.identity_key(),
        fixture.alice.keys().identity_public_key()
    );
    let (one_time, _) =
        crate::prekey_batch::generate_one_time_prekeys(1, &|_| false).expect("one-time");
    let with = verified.public_bundle(one_time.first()).expect("bundle");
    assert!(with.has_one_time_prekey());
    assert_eq!(with.device_key(), Some(&public(&fixture.device_key)));
}

#[test]
fn a_non_canonical_one_time_prekey_is_refused() {
    let fixture = Fixture::new();
    let verified = fixture.verify(&fixture.signed(1)).expect("verifies");
    let (mut one_time, _) =
        crate::prekey_batch::generate_one_time_prekeys(1, &|_| false).expect("one-time");
    one_time[0].public_key[32] |= 0x80;
    assert_eq!(
        verified.public_bundle(one_time.first()).err(),
        Some(DirectoryError::InvalidKey)
    );
}

/// ADR 0014 section 2.6 rule 4: the valid ids are `1..=MAX_PREKEY_ID`.
#[test]
fn a_one_time_prekey_id_is_accepted_only_inside_one_to_the_24_bit_maximum() {
    let fixture = Fixture::new();
    let verified = fixture.verify(&fixture.signed(1)).expect("verifies");
    let (one_time, _) =
        crate::prekey_batch::generate_one_time_prekeys(1, &|_| false).expect("one-time");
    let cases = [
        (0, false),
        (1, true),
        (MAX_PREKEY_ID, true),
        (MAX_PREKEY_ID + 1, false),
        (u32::MAX, false),
    ];
    for (id, accepted) in cases {
        let prekey = OneTimePrekey {
            id,
            public_key: one_time[0].public_key,
        };
        let outcome = verified.public_bundle(Some(&prekey));
        assert_eq!(outcome.is_ok(), accepted, "id {id}");
        if !accepted {
            assert_eq!(outcome.err(), Some(DirectoryError::InvalidKey), "id {id}");
        }
    }
}
