// SPDX-License-Identifier: AGPL-3.0-only
//! The sealed private prekeys with a retired pair (ADR 0014 section 2.6.1):
//! the round trip, stamped and unstamped, the canonical checks of the retired
//! part, and the frozen records of `retired_vector.rs`. Real AES-256-GCM, real
//! libsignal prekeys.

use super::tests::{
    RETIRED_AT, device, identity, open_it, plaintext_of, prekeys_holding, registration_id,
    sealed_around,
};
use super::*;
use crate::clock::tests::clock_at_millis;

const ROTATED_AT: u64 = 1_710_000_000_000;
const CONFIRMED_AT: u64 = 1_710_000_100_000;
/// Where the retired pair starts: after the current pair and the retired byte.
const RETIRED_PAIR_AT: usize = RETIRED_AT + 1;
/// Where the retired Kyber prekey starts, after the retired signed prekey.
const RETIRED_KYBER_AT: usize = RETIRED_PAIR_AT + 141;
/// Where the stamp starts, after the retired Kyber prekey.
const STAMP_AT: usize = RETIRED_KYBER_AT + 4814;
/// The id of the current Kyber prekey, after the current signed prekey.
const KYBER_ID_AT: usize = 141;

/// Real prekeys for device 2 with `one_time` one-time prekeys, rotated once
/// and, when `confirmed`, stamped.
fn rotated_holding(one_time: usize, confirmed: bool) -> PrivatePrekeys {
    let (_, mut prekeys) = prekeys_holding(one_time);
    prekeys
        .rotate_static_prekeys(&identity(), &clock_at_millis(ROTATED_AT))
        .expect("rotated");
    if confirmed {
        assert_eq!(
            prekeys.stamp_retired(&clock_at_millis(CONFIRMED_AT)),
            Ok(true)
        );
    }
    prekeys
}

fn stamp_of(prekeys: &PrivatePrekeys) -> Option<u64> {
    prekeys
        .retired
        .as_ref()
        .and_then(|retired| retired.stamp)
        .map(std::num::NonZeroU64::get)
}

#[test]
fn a_set_with_a_retired_pair_survives_the_seal_stamped_and_unstamped() {
    for (confirmed, stamp) in [(false, None), (true, Some(CONFIRMED_AT))] {
        let root_key = RootKey::generate(None);
        let prekeys = rotated_holding(2, confirmed);
        let opened = open_it(&root_key, &prekeys.seal(&root_key).expect("seal")).expect("open");
        assert_eq!(plaintext_of(&opened), plaintext_of(&prekeys));
        assert_eq!(opened.retired_prekey_ids(), prekeys.retired_prekey_ids());
        assert_eq!(opened.static_prekey_ids(), prekeys.static_prekey_ids());
        assert_eq!(opened.one_time_prekey_ids(), prekeys.one_time_prekey_ids());
        assert_eq!(stamp_of(&opened), stamp, "confirmed {confirmed}");
    }
}

#[test]
fn the_retired_pair_and_its_stamp_sit_after_the_current_pair() {
    let prekeys = rotated_holding(1, true);
    let plaintext = plaintext_of(&prekeys);
    let retired = prekeys.retired_prekey_ids().expect("retired");
    assert_eq!(plaintext[RETIRED_AT], 1);
    assert_eq!(
        plaintext[RETIRED_PAIR_AT..RETIRED_PAIR_AT + 4],
        retired.signed_prekey_id().to_be_bytes()
    );
    assert_eq!(
        plaintext[RETIRED_KYBER_AT..RETIRED_KYBER_AT + 4],
        retired.kyber_prekey_id().to_be_bytes()
    );
    assert_eq!(
        plaintext[STAMP_AT..STAMP_AT + 8],
        CONFIRMED_AT.to_be_bytes()
    );
    assert_eq!(plaintext[STAMP_AT + 8], 1, "the count follows the stamp");
    let unstamped = plaintext_of(&rotated_holding(1, false));
    assert_eq!(unstamped[STAMP_AT..STAMP_AT + 8], [0; 8]);
}

/// Sealed with the real key and AAD, a retired part that no rotation writes is
/// refused after the tag; the unedited plaintext is the control.
#[test]
fn a_retired_part_that_no_rotation_writes_is_refused_after_the_tag() {
    let root_key = RootKey::generate(None);
    let canonical = plaintext_of(&rotated_holding(1, true));
    assert!(open_it(&root_key, &sealed_around(&root_key, &canonical)).is_ok());

    let mut same_signed_id = canonical.clone();
    same_signed_id.copy_within(0..4, RETIRED_PAIR_AT);
    let mut same_kyber_id = canonical.clone();
    same_kyber_id.copy_within(KYBER_ID_AT..KYBER_ID_AT + 4, RETIRED_KYBER_AT);
    let mut no_retired_byte = canonical.clone();
    no_retired_byte[RETIRED_AT] = 0;
    let mut retired_byte_two = canonical.clone();
    retired_byte_two[RETIRED_AT] = 2;
    for (name, edited) in [
        ("retired signed id equal to the current one", same_signed_id),
        ("retired Kyber id equal to the current one", same_kyber_id),
        ("retired byte 0 with a retired pair", no_retired_byte),
        ("retired byte 2", retired_byte_two),
    ] {
        assert_eq!(
            open_it(&root_key, &sealed_around(&root_key, &edited)).err(),
            Some(LocalProtectionError::Malformed),
            "{name}"
        );
    }
}

#[test]
fn a_frozen_record_with_a_stamped_retired_pair_opens_and_seals_again() {
    check_frozen(&super::retired_vector::STAMPED, Some(CONFIRMED_AT));
}

#[test]
fn a_frozen_record_with_an_unstamped_retired_pair_opens_and_seals_again() {
    check_frozen(&super::retired_vector::UNSTAMPED, None);
}

/// The frozen record opens under its root key to the recorded ids and stamp,
/// the plaintext read back is the canonical one, and the set seals again to a
/// record that opens to the same plaintext.
fn check_frozen(vector: &super::retired_vector::FrozenRecord, stamp: Option<u64>) {
    let root_key = RootKey::from_test_bytes(super::retired_vector::ROOT_KEY);
    let sealed = from_hex(vector.sealed);
    let opened = open_it(&root_key, &sealed).expect("the frozen record opens");
    let current = opened.static_prekey_ids();
    let retired = opened.retired_prekey_ids().expect("a retired pair");
    assert_eq!(
        (current.signed_prekey_id(), current.kyber_prekey_id()),
        vector.current
    );
    assert_eq!(
        (retired.signed_prekey_id(), retired.kyber_prekey_id()),
        vector.retired
    );
    assert_eq!(opened.one_time_prekey_ids(), vector.one_time);
    assert_eq!(stamp_of(&opened), stamp);
    let resealed = opened.seal(&root_key).expect("seal");
    let reopened = open_it(&root_key, &resealed).expect("open");
    assert_eq!(plaintext_of(&reopened), plaintext_of(&opened));
    assert_eq!(registration_id().get(), 4242);
    assert_eq!(opened.device_id, device());
}

fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}
