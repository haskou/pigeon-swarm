// SPDX-License-Identifier: AGPL-3.0-only
//! The grants of a linked device, stored under its sender address in a real
//! profile (`SQLCipher`, Argon2id at its production cost, real write keys).

use pigeon_crypto::{
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    mailbox_write_key::MailboxWriteKey,
    registration_id::RegistrationId,
    write_grant::WriteGrant,
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::{identity_records::NetworkId, mailbox::MailboxId};
use pigeon_store::offered_keys::{self, OfferedKeys};

use crate::{
    kdf_slots::{KdfSlot, exclusive_memory_lock},
    linking::GrantSender,
    profile::{Profile, ProfileError},
};

const SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const PASSWORD: &str = "linked grants test password";

fn profile() -> (tempfile::TempDir, KdfSlot, Profile) {
    let lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let profile = Profile::open_or_create(
        &directory.path().join("profile.db"),
        PASSWORD.as_bytes(),
        SEED,
    )
    .unwrap();
    (directory, lock, profile)
}

/// The sender address of a device that was just linked, and its key.
fn sender() -> (GrantSender, DeviceAuthPublicKey) {
    let account =
        pigeon_core::account::Account::from_seed_bytes(SEED, RegistrationId::generate()).unwrap();
    let key = DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap();
    (
        GrantSender::of_device(&account.account_id().unwrap(), &key),
        key,
    )
}

fn write_key() -> MailboxWriteKey {
    MailboxWriteKey::generate(None, &SystemClock).unwrap()
}

fn grant_with(key: &MailboxWriteKey, network: &[u8], version: u64) -> WriteGrant {
    WriteGrant::new(
        NetworkId::new(network.to_vec()).unwrap(),
        MailboxId::new([network[0]; 32]),
        key,
        version,
    )
}

#[test]
fn the_grants_are_stored_under_the_address_of_the_linked_device() {
    let (_directory, _lock, profile) = profile();
    let (sender, device_key) = sender();
    let grants = [
        grant_with(&write_key(), b"public", 1),
        grant_with(&write_key(), b"private", 1),
    ];
    profile
        .store_linked_device_grants(&sender, &grants, &device_key)
        .unwrap();
    let held = profile.received_grants().unwrap();
    assert_eq!(held.len(), 2);
    assert!(held.iter().all(|carried| carried.sender() == &sender));
}

#[test]
fn no_grant_is_stored_for_an_empty_list() {
    let (_directory, _lock, profile) = profile();
    let (sender, device_key) = sender();
    profile
        .store_linked_device_grants(&sender, &[], &device_key)
        .unwrap();
    assert!(profile.received_grants().unwrap().is_empty());
}

#[test]
fn storing_the_same_grants_again_changes_nothing() {
    let (_directory, _lock, profile) = profile();
    let (sender, device_key) = sender();
    let key = write_key();
    let grants = [grant_with(&key, b"public", 1)];
    profile
        .store_linked_device_grants(&sender, &grants, &device_key)
        .unwrap();
    profile
        .store_linked_device_grants(&sender, &grants, &device_key)
        .unwrap();
    assert_eq!(profile.received_grants().unwrap().len(), 1);
}

#[test]
fn a_conflicting_grant_of_the_same_version_is_refused_and_the_first_stays() {
    let (_directory, _lock, profile) = profile();
    let (sender, device_key) = sender();
    profile
        .store_linked_device_grants(
            &sender,
            &[grant_with(&write_key(), b"public", 1)],
            &device_key,
        )
        .unwrap();
    let refused = profile.store_linked_device_grants(
        &sender,
        &[grant_with(&write_key(), b"public", 1)],
        &device_key,
    );
    assert!(matches!(refused, Err(ProfileError::Store(_))));
    assert_eq!(profile.received_grants().unwrap().len(), 1);
}

/// Records `key` as offered, as the keep of a list that names it does.
fn offer(profile: &Profile, keys: &[&DeviceAuthPublicKey]) {
    let mut set = OfferedKeys::new();
    for key in keys {
        set = set.with(**key).unwrap();
    }
    offered_keys::replace(&profile.database, None, &set).unwrap();
}

#[test]
fn storing_the_grants_removes_the_offered_key_in_the_same_transaction() {
    let (_directory, _lock, profile) = profile();
    let (sender, device_key) = sender();
    let (_, other) = self::sender();
    offer(&profile, &[&device_key, &other]);

    profile
        .store_linked_device_grants(
            &sender,
            &[grant_with(&write_key(), b"public", 1)],
            &device_key,
        )
        .unwrap();

    let recorded = profile.offered_keys().unwrap();
    assert!(!recorded.contains(&device_key), "settled with its grants");
    assert!(recorded.contains(&other), "another linking is not settled");
    assert_eq!(profile.received_grants().unwrap().len(), 1);
}

#[test]
fn a_grant_that_cannot_be_stored_stores_none_of_the_batch_and_still_settles_the_key() {
    let (_directory, _lock, profile) = profile();
    let (sender, device_key) = sender();
    profile
        .store_linked_device_grants(
            &sender,
            &[grant_with(&write_key(), b"public", 1)],
            &device_key,
        )
        .unwrap();
    offer(&profile, &[&device_key]);

    // The first grant of the batch is new, the second conflicts with the held
    // one: the transaction rolls back, so the first is not stored either.
    let refused = profile.store_linked_device_grants(
        &sender,
        &[
            grant_with(&write_key(), b"private", 1),
            grant_with(&write_key(), b"public", 1),
        ],
        &device_key,
    );

    assert!(matches!(refused, Err(ProfileError::Store(_))));
    assert_eq!(
        profile.received_grants().unwrap().len(),
        1,
        "no grant of the failed batch is stored"
    );
    assert!(
        profile.offered_keys().unwrap().is_empty(),
        "the device is listed and linked: the key is settled on its own (A9 GrantsNotStored)"
    );
}

#[test]
fn storing_grants_for_a_key_that_was_not_offered_leaves_the_offered_keys_alone() {
    let (_directory, _lock, profile) = profile();
    let (sender, device_key) = sender();
    let (_, other) = self::sender();
    offer(&profile, &[&other]);

    profile
        .store_linked_device_grants(
            &sender,
            &[grant_with(&write_key(), b"public", 1)],
            &device_key,
        )
        .unwrap();

    assert!(profile.offered_keys().unwrap().contains(&other));
}

#[test]
fn a_damaged_record_of_offered_keys_stops_the_storing_of_grants() {
    let (_directory, _lock, profile) = profile();
    let (sender, device_key) = sender();
    profile
        .database
        .put("own.offered_keys.v1", &[9, 9])
        .unwrap();

    let refused = profile.store_linked_device_grants(
        &sender,
        &[grant_with(&write_key(), b"public", 1)],
        &device_key,
    );

    assert!(matches!(refused, Err(ProfileError::Store(_))));
    assert!(profile.received_grants().unwrap().is_empty());
}
