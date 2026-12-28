// SPDX-License-Identifier: AGPL-3.0-only
//! The rotation of the signed and Kyber prekeys, the stamp and the wipe of the
//! retired pair, the due rule and the static bundle of the current pair (ADR
//! 0014 section 2.6.1). Real libsignal keys and signatures,
//! no stand-ins; the first messages to both pairs are in
//! `tests/it/prekey_rotation.rs`.

use pigeon_proto::directory::DeviceBundle;

use super::retired::RetiredPrekeys;
use super::*;
use crate::clock::tests::{FixedClock, clock_at_millis};
use crate::device_auth::DeviceAuthKey;
use crate::device_bundle::sign_device_bundle;
use crate::mothers;
use crate::prekey_batch::generate_one_time_prekeys;
use crate::random::AbortingRng;
use crate::test_support::assert_zeroize_on_drop;
use pigeon_keys::test_support;

const GENERATED_AT: u64 = 1_700_000_000_000;
const ROTATED_AT: u64 = 1_710_000_000_000;
const CONFIRMED_AT: u64 = 1_710_000_100_000;
const GRACE_MILLIS: u64 = 2_592_000_000;

fn identity() -> IdentityPrivateKey {
    mothers::seed_a()
        .expect("seed")
        .identity()
        .expect("identity")
}

fn other_identity() -> IdentityPrivateKey {
    mothers::seed_b()
        .expect("seed")
        .identity()
        .expect("identity")
}

/// Real static prekeys of `identity` for device 2, with `one_time` one-time
/// prekeys merged in.
fn prekeys_of(identity: &IdentityPrivateKey, one_time: usize) -> PrivatePrekeys {
    let (_, mut prekeys) = generate_static_prekeys_with_registration_id(
        identity,
        DeviceId::new(2).expect("valid"),
        RegistrationId::new(4242).expect("valid"),
        &clock_at_millis(GENERATED_AT),
    )
    .expect("prekeys");
    let (_, batch) = generate_one_time_prekeys(one_time, &|_| false).expect("batch");
    prekeys.add_one_time_prekeys(batch).expect("merged");
    prekeys
}

fn prekeys(one_time: usize) -> PrivatePrekeys {
    prekeys_of(&identity(), one_time)
}

/// The set rotated once at `ROTATED_AT`.
fn rotated(one_time: usize) -> PrivatePrekeys {
    let mut prekeys = prekeys(one_time);
    prekeys
        .rotate_static_prekeys(&identity(), &clock_at_millis(ROTATED_AT))
        .expect("rotated");
    prekeys
}

/// The set rotated and stamped at `CONFIRMED_AT`.
fn stamped() -> PrivatePrekeys {
    let mut prekeys = rotated(2);
    assert_eq!(
        prekeys.stamp_retired(&clock_at_millis(CONFIRMED_AT)),
        Ok(true)
    );
    prekeys
}

/// The whole set in its canonical bytes: equal bytes mean an unchanged set.
fn bytes_of(prekeys: &PrivatePrekeys) -> Vec<u8> {
    prekeys.encode().expect("encodes").to_vec()
}

fn stamp_of(prekeys: &PrivatePrekeys) -> Option<u64> {
    prekeys
        .retired
        .as_ref()
        .and_then(|retired| retired.stamp)
        .map(std::num::NonZeroU64::get)
}

#[test]
fn a_rotation_makes_a_new_pair_with_other_ids_and_retires_the_old_one_unstamped() {
    let mut prekeys = prekeys(0);
    let before = prekeys.static_prekey_ids();
    assert_eq!(prekeys.retired_prekey_ids(), None);

    prekeys
        .rotate_static_prekeys(&identity(), &clock_at_millis(ROTATED_AT))
        .expect("rotated");

    let after = prekeys.static_prekey_ids();
    assert_ne!(after.signed_prekey_id(), before.signed_prekey_id());
    assert_ne!(after.kyber_prekey_id(), before.kyber_prekey_id());
    assert_eq!(prekeys.retired_prekey_ids(), Some(before));
    assert_eq!(stamp_of(&prekeys), None);
}

#[test]
fn the_rotated_bundle_carries_the_new_pair_signed_by_the_identity_key() {
    let mut prekeys = prekeys(1);
    let bundle = prekeys
        .rotate_static_prekeys(&identity(), &clock_at_millis(ROTATED_AT))
        .expect("rotated");
    let parts = bundle_keys::read(&bundle.bundle).expect("parts");
    let identity_public = identity().public_key().expect("public");
    assert_eq!(bundle.identity_key(), &identity_public);
    assert_eq!(bundle.device_id(), prekeys.device_id);
    assert_eq!(parts.registration_id, 4242);
    assert_eq!(parts.one_time, None, "one-time prekeys travel in batches");
    assert_eq!(parts.signed, prekeys.signed.bundle_part());
    assert_eq!(parts.kyber, prekeys.kyber.bundle_part());
    assert!(identity_public.verify_xeddsa(parts.signed.key.as_bytes(), &parts.signed.signature));
    assert!(identity_public.verify_xeddsa(parts.kyber.key.as_bytes(), &parts.kyber.signature));
}

#[test]
fn the_new_pair_is_created_at_the_time_of_the_rotation_clock() {
    let prekeys = rotated(0);
    assert_eq!(
        crate::test_support::signed_record(&prekeys.signed).created_millis,
        ROTATED_AT
    );
    assert_eq!(
        crate::test_support::kyber_record(&prekeys.kyber).created_millis,
        ROTATED_AT
    );
}

#[test]
fn a_rotation_keeps_the_held_one_time_prekeys_in_their_order() {
    let mut prekeys = prekeys(5);
    let held = prekeys.one_time_prekey_ids();
    prekeys
        .rotate_static_prekeys(&identity(), &clock_at_millis(ROTATED_AT))
        .expect("rotated");
    assert_eq!(prekeys.one_time_prekey_ids(), held);
}

#[test]
fn a_rotation_while_a_retired_pair_is_held_is_refused_and_changes_nothing() {
    for (name, mut prekeys) in [("unstamped", rotated(2)), ("stamped", stamped())] {
        let before = bytes_of(&prekeys);
        assert_eq!(
            prekeys
                .rotate_static_prekeys(&identity(), &clock_at_millis(ROTATED_AT + 1))
                .err(),
            Some(CryptoError::RetiredPrekeysHeld),
            "{name}"
        );
        assert_eq!(bytes_of(&prekeys), before, "{name}");
    }
}

#[test]
fn a_rotation_by_another_identity_is_refused_and_changes_nothing() {
    let mut prekeys = prekeys(2);
    let before = bytes_of(&prekeys);
    assert_eq!(
        prekeys
            .rotate_static_prekeys(&other_identity(), &clock_at_millis(ROTATED_AT))
            .err(),
        Some(CryptoError::InvalidSignature)
    );
    assert_eq!(bytes_of(&prekeys), before);
}

/// One killer per half of the signature check: a set whose signed prekey, or
/// whose Kyber prekey only, another identity signed.
#[test]
fn a_rotation_is_refused_when_either_prekey_of_the_pair_has_another_signer() {
    let foreign = prekeys_of(&other_identity(), 0);
    let mut signed_by_another = prekeys(0);
    signed_by_another.signed = foreign.signed;
    let mut kyber_by_another = prekeys(0);
    kyber_by_another.kyber = foreign.kyber;
    for (name, mut prekeys) in [
        ("signed prekey", signed_by_another),
        ("Kyber prekey", kyber_by_another),
    ] {
        let before = bytes_of(&prekeys);
        assert_eq!(
            prekeys
                .rotate_static_prekeys(&identity(), &clock_at_millis(ROTATED_AT))
                .err(),
            Some(CryptoError::InvalidSignature),
            "{name}"
        );
        assert_eq!(bytes_of(&prekeys), before, "{name}");
    }
}

#[test]
fn a_rotation_at_a_clock_before_the_epoch_changes_nothing() {
    let mut prekeys = prekeys(1);
    let before = bytes_of(&prekeys);
    let clock = FixedClock(std::time::UNIX_EPOCH - Duration::from_secs(1));
    assert_eq!(
        prekeys.rotate_static_prekeys(&identity(), &clock).err(),
        Some(CryptoError::ClockBeforeEpoch)
    );
    assert_eq!(bytes_of(&prekeys), before);
}

#[test]
fn an_id_drawn_around_the_avoided_one_covers_every_other_id_once() {
    assert_eq!(id_other_than(4, 5), 4);
    assert_eq!(id_other_than(5, 5), 6);
    assert_eq!(id_other_than(6, 5), 7);
    assert_eq!(id_other_than(1, 1), 2);
    assert_eq!(id_other_than(MAX_PREKEY_ID - 1, 1), MAX_PREKEY_ID);
    assert_eq!(
        id_other_than(MAX_PREKEY_ID - 1, MAX_PREKEY_ID),
        MAX_PREKEY_ID - 1
    );
    assert_eq!(id_other_than(1, MAX_PREKEY_ID), 1);
}

#[test]
fn the_first_stamp_is_the_confirmation_time_and_a_later_one_never_moves_it() {
    let mut prekeys = rotated(1);
    assert_eq!(
        prekeys.stamp_retired(&clock_at_millis(CONFIRMED_AT)),
        Ok(true)
    );
    assert_eq!(stamp_of(&prekeys), Some(CONFIRMED_AT));
    assert_eq!(
        prekeys.stamp_retired(&clock_at_millis(CONFIRMED_AT + 60_000)),
        Ok(false)
    );
    assert_eq!(stamp_of(&prekeys), Some(CONFIRMED_AT));
}

#[test]
fn a_set_without_a_retired_pair_has_nothing_to_stamp() {
    let mut prekeys = prekeys(1);
    let before = bytes_of(&prekeys);
    assert_eq!(
        prekeys.stamp_retired(&clock_at_millis(CONFIRMED_AT)),
        Ok(false)
    );
    assert_eq!(bytes_of(&prekeys), before);
}

#[test]
fn a_clock_at_or_before_the_epoch_gives_no_stamp() {
    let before_epoch = FixedClock(std::time::UNIX_EPOCH - Duration::from_secs(1));
    for clock in [clock_at_millis(0), before_epoch] {
        let mut prekeys = rotated(0);
        assert_eq!(
            prekeys.stamp_retired(&clock),
            Err(CryptoError::ClockBeforeEpoch)
        );
        assert_eq!(stamp_of(&prekeys), None);
    }
}

#[test]
fn only_a_stamp_later_than_the_clock_is_brought_back_to_it() {
    let mut prekeys = stamped();
    let before = bytes_of(&prekeys);
    for at in [CONFIRMED_AT, CONFIRMED_AT + 1] {
        let clock = clock_at_millis(at);
        assert_eq!(prekeys.bring_back_retired_stamp(&clock), Ok(false));
        assert_eq!(bytes_of(&prekeys), before, "{at}");
    }

    let behind = clock_at_millis(CONFIRMED_AT - 1);
    assert_eq!(prekeys.bring_back_retired_stamp(&behind), Ok(true));
    assert_eq!(stamp_of(&prekeys), Some(CONFIRMED_AT - 1));
    assert_eq!(prekeys.bring_back_retired_stamp(&behind), Ok(false));
}

#[test]
fn a_pair_with_no_stamp_and_a_set_with_no_retired_pair_have_none_to_bring_back() {
    for mut prekeys in [rotated(1), prekeys(1)] {
        let before = bytes_of(&prekeys);
        let clock = clock_at_millis(1);
        assert_eq!(prekeys.bring_back_retired_stamp(&clock), Ok(false));
        assert_eq!(bytes_of(&prekeys), before);
    }
}

#[test]
fn a_clock_at_or_before_the_epoch_brings_no_stamp_back() {
    let before_epoch = FixedClock(std::time::UNIX_EPOCH - Duration::from_secs(1));
    for clock in [clock_at_millis(0), before_epoch] {
        let mut prekeys = stamped();
        assert_eq!(
            prekeys.bring_back_retired_stamp(&clock),
            Err(CryptoError::ClockBeforeEpoch)
        );
        assert_eq!(stamp_of(&prekeys), Some(CONFIRMED_AT));
    }
}

#[test]
fn the_retired_pair_is_kept_one_millisecond_before_the_grace_ends_and_wiped_at_its_end() {
    let mut prekeys = stamped();
    let retired = prekeys.retired_prekey_ids();
    let current = prekeys.static_prekey_ids();
    let one_time = prekeys.one_time_prekey_ids();

    let end = CONFIRMED_AT + GRACE_MILLIS;
    assert_eq!(prekeys.drop_retired(&clock_at_millis(end - 1)), None);
    assert_eq!(prekeys.retired_prekey_ids(), retired);

    assert_eq!(prekeys.drop_retired(&clock_at_millis(end)), retired);
    assert_eq!(prekeys.retired_prekey_ids(), None);
    assert_eq!(prekeys.static_prekey_ids(), current);
    assert_eq!(prekeys.one_time_prekey_ids(), one_time);
    assert_eq!(prekeys.drop_retired(&clock_at_millis(end + 1)), None);
}

#[test]
fn an_unstamped_pair_is_never_wiped() {
    let mut prekeys = rotated(1);
    let retired = prekeys.retired_prekey_ids();
    for at in [ROTATED_AT + GRACE_MILLIS, u64::MAX / 2] {
        assert_eq!(prekeys.drop_retired(&clock_at_millis(at)), None);
    }
    assert_eq!(prekeys.retired_prekey_ids(), retired);
}

#[test]
fn a_clock_before_the_stamp_or_before_the_epoch_wipes_nothing() {
    let mut prekeys = stamped();
    let before = bytes_of(&prekeys);
    let before_epoch = FixedClock(std::time::UNIX_EPOCH - Duration::from_secs(1));
    assert_eq!(prekeys.drop_retired(&before_epoch), None);
    assert_eq!(
        prekeys.drop_retired(&clock_at_millis(CONFIRMED_AT - 1)),
        None
    );
    assert_eq!(bytes_of(&prekeys), before);
}

#[test]
fn a_stamp_whose_grace_end_overflows_wipes_nothing() {
    let mut prekeys = rotated(0);
    let late = u64::MAX - GRACE_MILLIS + 1;
    if let Some(retired) = prekeys.retired.as_mut() {
        retired.stamp = std::num::NonZeroU64::new(late);
    }
    let far = FixedClock(std::time::UNIX_EPOCH + Duration::from_millis(u64::MAX));
    assert_eq!(prekeys.drop_retired(&far), None);
    assert!(prekeys.retired_prekey_ids().is_some());
}

#[test]
fn after_the_wipe_the_set_rotates_again() {
    let mut prekeys = stamped();
    assert!(
        prekeys
            .drop_retired(&clock_at_millis(CONFIRMED_AT + GRACE_MILLIS))
            .is_some()
    );
    let current = prekeys.static_prekey_ids();
    prekeys
        .rotate_static_prekeys(&identity(), &clock_at_millis(CONFIRMED_AT + GRACE_MILLIS))
        .expect("rotated again");
    assert_eq!(prekeys.retired_prekey_ids(), Some(current));
}

#[test]
fn the_grace_constant_is_thirty_days() {
    assert_eq!(RETIRED_STATIC_PREKEY_GRACE.as_secs(), 2_592_000);
    assert_eq!(
        u128::from(GRACE_MILLIS),
        RETIRED_STATIC_PREKEY_GRACE.as_millis()
    );
}

/// The retired pair holds its private keys only in wiped blocks: if a field
/// becomes a libsignal record or plain bytes, this does not compile.
#[test]
fn the_retired_private_keys_stay_in_wiped_blocks() {
    const _: fn(RetiredPrekeys) -> (SignedPrekeySecret, KyberPrekeySecret) =
        |RetiredPrekeys {
             signed,
             kyber,
             stamp: _,
         }| (signed, kyber);
    const _: fn(PrivatePrekeys) -> Option<Box<RetiredPrekeys>> =
        |PrivatePrekeys {
             registration_id: _,
             device_id: _,
             one_time: _,
             signed: _,
             kyber: _,
             retired,
         }| retired;
    assert_zeroize_on_drop::<SignedPrekeySecret>();
    assert_zeroize_on_drop::<KyberPrekeySecret>();
    assert_zeroize_on_drop::<RetiredPrekeys>();
}

// ---- the due rule of row P1 (spec 3.2.1; ADR 0014 section 2.6.1) ----

/// [`STATIC_PREKEY_ROTATION_PERIOD`] in milliseconds, as a literal.
const PERIOD_MILLIS: u64 = 2_592_000_000;

/// Real static prekeys of `identity()` whose pair was created at `created`
/// milliseconds since the epoch.
fn created_at(created: u64) -> PrivatePrekeys {
    let (_, prekeys) = generate_static_prekeys_with_registration_id(
        &identity(),
        DeviceId::new(2).expect("valid"),
        RegistrationId::new(4242).expect("valid"),
        &FixedClock(std::time::UNIX_EPOCH + std::time::Duration::from_millis(created)),
    )
    .expect("prekeys");
    prekeys
}

#[test]
fn the_rotation_period_is_thirty_days_the_grace_period() {
    assert_eq!(STATIC_PREKEY_ROTATION_PERIOD.as_secs(), 2_592_000);
    assert_eq!(STATIC_PREKEY_ROTATION_PERIOD, RETIRED_STATIC_PREKEY_GRACE);
}

#[test]
fn the_pair_is_due_from_exactly_the_period_after_its_creation() {
    let prekeys = prekeys(0);
    let due_at = |millis: u64| prekeys.static_rotation_due(&clock_at_millis(millis));
    assert!(!due_at(GENERATED_AT), "a new pair");
    assert!(
        !due_at(GENERATED_AT + PERIOD_MILLIS - 1),
        "one millisecond short"
    );
    assert!(due_at(GENERATED_AT + PERIOD_MILLIS), "exactly the period");
    assert!(due_at(GENERATED_AT + PERIOD_MILLIS + 1), "past the period");
}

#[test]
fn a_clock_without_a_time_or_before_the_creation_is_never_due() {
    let prekeys = prekeys(0);
    let before_the_epoch = FixedClock(std::time::UNIX_EPOCH - std::time::Duration::from_secs(1));
    assert!(!prekeys.static_rotation_due(&before_the_epoch), "no time");
    assert!(
        !prekeys.static_rotation_due(&clock_at_millis(GENERATED_AT - 1)),
        "before the creation"
    );
    assert!(
        !prekeys.static_rotation_due(&clock_at_millis(1)),
        "long before the creation"
    );
    assert!(
        prekeys.static_rotation_due(&clock_at_millis(GENERATED_AT + PERIOD_MILLIS)),
        "the twin: a clock past the period"
    );
}

#[test]
fn the_current_pair_is_later_than_a_clock_only_before_its_own_creation() {
    let before_the_epoch = FixedClock(std::time::UNIX_EPOCH - std::time::Duration::from_secs(1));
    let mut prekeys = prekeys(0);
    let later_than = |prekeys: &PrivatePrekeys, millis: u64| {
        prekeys.current_pair_is_later_than(&clock_at_millis(millis))
    };
    assert!(later_than(&prekeys, GENERATED_AT - 1));
    assert!(!later_than(&prekeys, GENERATED_AT));
    assert!(!later_than(&prekeys, GENERATED_AT + 1));
    assert!(!prekeys.current_pair_is_later_than(&before_the_epoch));

    prekeys
        .rotate_static_prekeys(&identity(), &clock_at_millis(ROTATED_AT))
        .expect("rotated");
    assert!(later_than(&prekeys, ROTATED_AT - 1), "the new pair counts");
    assert!(!later_than(&prekeys, ROTATED_AT));
}

#[test]
fn a_pair_whose_rotation_time_overflows_is_never_due() {
    let overflowing = created_at(u64::MAX - PERIOD_MILLIS + 1);
    assert!(!overflowing.static_rotation_due(&clock_at_millis(u64::MAX)));
    let last = created_at(u64::MAX - PERIOD_MILLIS);
    assert!(
        last.static_rotation_due(&clock_at_millis(u64::MAX)),
        "the twin: the last creation whose sum fits"
    );
}

#[test]
fn a_held_retired_pair_is_never_due_whatever_its_age_and_its_drop_makes_the_set_due() {
    let mut prekeys = rotated(0);
    let long_after = ROTATED_AT + 10 * PERIOD_MILLIS;
    assert!(
        !prekeys.static_rotation_due(&clock_at_millis(long_after)),
        "unstamped and held"
    );
    assert_eq!(
        prekeys.stamp_retired(&clock_at_millis(CONFIRMED_AT)),
        Ok(true)
    );
    let wiped_at = clock_at_millis(CONFIRMED_AT + GRACE_MILLIS);
    assert!(
        !prekeys.static_rotation_due(&wiped_at),
        "stamped and still held"
    );

    assert!(prekeys.drop_retired(&wiped_at).is_some());

    assert!(
        prekeys.static_rotation_due(&wiped_at),
        "no pair held, the current one older than the period"
    );
}

// ---- the static bundle of the current pair (ADR 0014 section 2.6.1) ----

/// The set of `identity()` and its first static bundle, signed at version 1
/// by a device key of account A, as a rotation record keeps a bundle.
fn set_and_first_bundle() -> (PrivatePrekeys, DeviceBundle) {
    let (public, prekeys) = generate_static_prekeys_with_registration_id(
        &identity(),
        DeviceId::new(2).expect("valid"),
        RegistrationId::new(4242).expect("valid"),
        &clock_at_millis(GENERATED_AT),
    )
    .expect("prekeys");
    (prekeys, device_signed(&public, 1))
}

/// `bundle` signed at `version` by a device key of account A, the account of
/// `identity()`.
fn device_signed(bundle: &PublicBundle, version: u64) -> DeviceBundle {
    let device_key = DeviceAuthKey::generate_for_tests().expect("random");
    let own = mothers::account_keys_a().expect("keys");
    sign_device_bundle(&device_key, &own, version, bundle).expect("signed")
}

/// Another static bundle of the same identity and device: other keys, each
/// signed by `identity()`.
fn another_bundle_of_the_identity() -> DeviceBundle {
    set_and_first_bundle().1
}

/// Whether the identity key `bundle` names, read by libsignal alone, verifies
/// the signed prekey's signature.
fn identity_verifies_signed_prekey(identity_key: &[u8], bundle: &DeviceBundle) -> bool {
    test_support::libsignal_reads_and_verifies(
        identity_key,
        &bundle.signed_prekey.public_key,
        &bundle.signed_prekey.signature,
    )
}

#[test]
fn the_first_bundle_and_the_bundle_of_a_rotation_are_the_current_static_bundle_of_their_set() {
    let (mut prekeys, first) = set_and_first_bundle();
    assert!(
        prekeys.holds_current_static_bundle(&first),
        "the first bundle"
    );

    let rotated = prekeys
        .rotate_static_prekeys(&identity(), &clock_at_millis(ROTATED_AT))
        .expect("rotated");
    let second = device_signed(&rotated, 2);

    assert!(
        prekeys.holds_current_static_bundle(&second),
        "the bundle the rotation returned, signed at the next version"
    );
}

#[test]
fn the_bundle_of_the_pair_a_rotation_retired_is_not_the_current_static_bundle() {
    let (mut prekeys, first) = set_and_first_bundle();
    assert!(prekeys.holds_current_static_bundle(&first), "the twin");

    prekeys
        .rotate_static_prekeys(&identity(), &clock_at_millis(ROTATED_AT))
        .expect("rotated");

    assert!(
        prekeys.retired_prekey_ids().is_some(),
        "the old pair is held"
    );
    assert!(!prekeys.holds_current_static_bundle(&first));
}

#[test]
fn a_bundle_naming_another_identity_key_is_not_the_current_static_bundle() {
    let (prekeys, bundle) = set_and_first_bundle();

    let mut other_account = bundle.clone();
    other_account.identity_public_key = other_identity().public_key().expect("public").serialize();
    // The own key with bit 255 set: libsignal reads it as the same point and
    // verifies the own signatures under it, so only the canonical parser
    // refuses this second encoding (ADR 0001 section 2.9).
    let mut high_bit = bundle.clone();
    high_bit.identity_public_key[32] |= 0b1000_0000;
    assert_ne!(high_bit.identity_public_key, bundle.identity_public_key);
    assert!(
        identity_verifies_signed_prekey(&high_bit.identity_public_key, &bundle),
        "the second encoding verifies in libsignal"
    );
    assert!(IdentityPublicKey::from_serialized(&high_bit.identity_public_key).is_err());

    assert!(prekeys.holds_current_static_bundle(&bundle), "the twin");
    for (name, changed) in [
        ("another account's canonical key", other_account),
        ("the own key with bit 255 set", high_bit),
    ] {
        assert!(!prekeys.holds_current_static_bundle(&changed), "{name}");
    }
}

#[test]
fn a_bundle_whose_signed_prekey_id_key_or_signature_differs_is_not_the_current_static_bundle() {
    let (prekeys, bundle) = set_and_first_bundle();
    let identity_key = bundle.identity_public_key;

    let mut other_id = bundle.clone();
    other_id.signed_prekey.id = id_other_than(1, bundle.signed_prekey.id);
    // Same id, another key with its own valid signature by the identity: an
    // id check alone, or the signatures alone, would take it.
    let other = another_bundle_of_the_identity();
    let mut other_key = bundle.clone();
    other_key.signed_prekey.public_key = other.signed_prekey.public_key;
    other_key.signed_prekey.signature = other.signed_prekey.signature;
    assert!(identity_verifies_signed_prekey(&identity_key, &other_key));
    // Same key, a second valid signature (`XEdDSA` is randomized).
    let mut resigned = bundle.clone();
    resigned.signed_prekey.signature = identity()
        .curve_key()
        .sign(&bundle.signed_prekey.public_key, &mut AbortingRng)
        .expect("signed");
    assert_ne!(
        resigned.signed_prekey.signature,
        bundle.signed_prekey.signature
    );
    assert!(identity_verifies_signed_prekey(&identity_key, &resigned));
    // Same signature with `s + L`: the encoding libsignal alone accepts.
    let mut malleated = bundle.clone();
    malleated.signed_prekey.signature =
        test_support::with_group_order_added(&bundle.signed_prekey.signature).expect("s < L");

    assert!(prekeys.holds_current_static_bundle(&bundle), "the twin");
    for (name, changed) in [
        ("another id", other_id),
        ("the same id with another key", other_key),
        ("another valid signature", resigned),
        ("the signature with s + L", malleated),
    ] {
        assert!(!prekeys.holds_current_static_bundle(&changed), "{name}");
    }
}

#[test]
fn a_bundle_whose_kyber_prekey_id_key_or_signature_differs_is_not_the_current_static_bundle() {
    let (prekeys, bundle) = set_and_first_bundle();

    let mut other_id = bundle.clone();
    other_id.kyber_prekey.id = id_other_than(1, bundle.kyber_prekey.id);
    let other = another_bundle_of_the_identity();
    let mut other_key = bundle.clone();
    other_key.kyber_prekey.public_key = other.kyber_prekey.public_key.clone();
    other_key.kyber_prekey.signature = other.kyber_prekey.signature;
    let mut resigned = bundle.clone();
    resigned.kyber_prekey.signature = identity()
        .curve_key()
        .sign(bundle.kyber_prekey.public_key.as_slice(), &mut AbortingRng)
        .expect("signed");
    assert_ne!(
        resigned.kyber_prekey.signature,
        bundle.kyber_prekey.signature
    );
    let mut malleated = bundle.clone();
    malleated.kyber_prekey.signature =
        test_support::with_group_order_added(&bundle.kyber_prekey.signature).expect("s < L");

    assert!(prekeys.holds_current_static_bundle(&bundle), "the twin");
    for (name, changed) in [
        ("another id", other_id),
        ("the same id with another key", other_key),
        ("another valid signature", resigned),
        ("the signature with s + L", malleated),
    ] {
        assert!(!prekeys.holds_current_static_bundle(&changed), "{name}");
    }
}

#[test]
fn a_bundle_with_another_registration_id_or_device_id_is_not_the_current_static_bundle() {
    let (prekeys, bundle) = set_and_first_bundle();
    assert!(prekeys.holds_current_static_bundle(&bundle), "the twin");

    let mut other_registration = bundle.clone();
    other_registration.registration_id = 4243;
    let mut other_device = bundle.clone();
    other_device.device_id = 3;

    for (name, changed) in [
        ("another registration id", other_registration),
        ("another device id", other_device),
    ] {
        assert!(!prekeys.holds_current_static_bundle(&changed), "{name}");
    }
}
