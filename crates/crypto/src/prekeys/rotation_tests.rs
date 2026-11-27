// SPDX-License-Identifier: AGPL-3.0-only
//! The rotation of the signed and Kyber prekeys, the stamp and the wipe of the
//! retired pair (ADR 0014 section 2.6.1). Real libsignal keys and signatures,
//! no stand-ins; the first messages to both pairs are in
//! `tests/it/prekey_rotation.rs`.

use libsignal_protocol::GenericSignedPreKey as _;

use super::retired::RetiredPrekeys;
use super::*;
use crate::clock::tests::{FixedClock, clock_at_millis};
use crate::mothers;
use crate::prekey_batch::generate_one_time_prekeys;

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
    let expected = Timestamp::from_epoch_millis(ROTATED_AT);
    let signed = prekeys.signed.to_record().expect("signed record");
    let kyber = prekeys.kyber.to_record().expect("kyber record");
    assert_eq!(signed.timestamp().expect("timestamp"), expected);
    assert_eq!(kyber.timestamp().expect("timestamp"), expected);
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
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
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
