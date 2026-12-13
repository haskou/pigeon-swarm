// SPDX-License-Identifier: AGPL-3.0-only
//! The first `DeviceList` of an account (ADR 0028 section 2.5, ADR 0014 section
//! 2.13): signed only with the `CreationWitness` that the confirmation of the
//! account's seed made, refused for a witness of another account, and always
//! version 1 with the one device and nothing else. Real keys, real
//! signatures.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_crypto::creation::{CreationWitness, GROUP_LEN, begin};
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::device_list::{
    DeviceStatus, FIRST_LIST_VERSION, VerifiedDeviceList,
};
use pigeon_crypto::mothers::{Account, provisioning_a, provisioning_b};
use pigeon_proto::identity_records::RecordExtras;

/// The one device of a first list: its id and a fresh key.
fn device() -> (DeviceId, DeviceAuthPublicKey) {
    let key = DeviceAuthKey::generate_for_tests().expect("random");
    (
        DeviceId::new(1).expect("valid id"),
        key.public_key().expect("public key"),
    )
}

/// The witness a creation of `account` would have given.
fn witness_of(account: &Account) -> CreationWitness {
    CreationWitness::for_tests(account.identity_public_key())
}

#[test]
fn a_witness_of_another_account_signs_no_first_list() {
    let account = Account::of(provisioning_a());
    let other = Account::of(provisioning_b());
    let (device_id, key) = device();
    let refused = account
        .signer()
        .first_device_list(witness_of(&other), device_id, &key);
    assert_eq!(refused, Err(RecordError::WrongAccount));
    let signed = account
        .signer()
        .first_device_list(witness_of(&account), device_id, &key);
    assert!(signed.is_ok(), "the witness of the account signs its list");
}

#[test]
fn the_first_list_is_version_1_with_one_active_device_no_tombstone_and_no_extras() {
    let account = Account::of(provisioning_a());
    let (device_id, key) = device();
    let bytes = account
        .signer()
        .first_device_list(witness_of(&account), device_id, &key)
        .expect("signed");
    let list = VerifiedDeviceList::verify(&bytes, account.keys(), None).expect("verifies");
    assert_eq!(FIRST_LIST_VERSION, 1);
    assert_eq!(list.version(), FIRST_LIST_VERSION);
    assert_eq!(list.account_id(), account.keys().account_id());
    assert_eq!(list.devices().active(), vec![(device_id, key)]);
    assert_eq!(
        list.devices().status(&key),
        Some(DeviceStatus::Active(device_id))
    );
    assert_eq!(list.devices().revoked(), Vec::new());
    assert_eq!(list.devices().floor(), 0);
    assert_eq!(list.devices().compacted_count(), 0);
    assert_eq!(*list.extras(), RecordExtras::empty());
}

/// The answer the user types for the asked group of a displayed seed.
fn asked_group_of(pending: &mut pigeon_crypto::creation::PendingSeed) -> String {
    let group = pending.confirmation_group();
    pending
        .expose_for_display(|text| {
            // Each displayed group is its characters and then its check letter.
            let start = group * (GROUP_LEN + 1);
            text[start..start + GROUP_LEN].to_owned()
        })
        .expect("first display")
}

#[test]
fn a_confirmed_creation_signs_the_first_list_of_its_own_account_only() {
    let mut pending = begin().expect("begin");
    let answer = asked_group_of(&mut pending);
    let (seed, witness) = pending.confirm(&answer).expect("the asked group");
    let identity = seed.identity().expect("identity");
    let identity_pq = seed.identity_pq().expect("pq identity");
    let signer = RecordSigner::new(&identity, &identity_pq).expect("signer");
    let (device_id, key) = device();

    let stranger = Account::of(provisioning_a());
    assert_eq!(
        stranger
            .signer()
            .first_device_list(witness, device_id, &key),
        Err(RecordError::WrongAccount),
        "the witness of a created account is refused by another account"
    );

    let mut again = begin().expect("begin");
    let answer = asked_group_of(&mut again);
    let (_second_seed, second_witness) = again.confirm(&answer).expect("the asked group");
    assert_eq!(
        signer.first_device_list(second_witness, device_id, &key),
        Err(RecordError::WrongAccount),
        "a second creation's witness is not this account's"
    );
}

#[test]
fn the_witness_of_a_confirmation_signs_the_first_list_of_the_confirmed_seed() {
    let mut pending = begin().expect("begin");
    let answer = asked_group_of(&mut pending);
    let (seed, witness) = pending.confirm(&answer).expect("the asked group");
    let identity = seed.identity().expect("identity");
    let identity_pq = seed.identity_pq().expect("pq identity");
    let signer = RecordSigner::new(&identity, &identity_pq).expect("signer");
    let (device_id, key) = device();
    let bytes = signer
        .first_device_list(witness, device_id, &key)
        .expect("signed with the witness of its own confirmation");
    let list = VerifiedDeviceList::verify(&bytes, signer.keys(), None).expect("verifies");
    assert_eq!(list.version(), FIRST_LIST_VERSION);
    assert_eq!(list.devices().active(), vec![(device_id, key)]);
}
