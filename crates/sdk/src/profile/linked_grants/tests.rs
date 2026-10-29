// SPDX-License-Identifier: AGPL-3.0-only
//! The grants of a linked device, stored under its sender address in a real
//! profile (`SQLCipher`, Argon2id at its production cost, real write keys).

use pigeon_crypto::{
    device_auth::DeviceAuthKey, mailbox_write_key::MailboxWriteKey,
    registration_id::RegistrationId, write_grant::WriteGrant,
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::{identity_records::NetworkId, mailbox::MailboxId};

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

fn sender() -> GrantSender {
    let account =
        pigeon_core::account::Account::from_seed_bytes(SEED, RegistrationId::generate()).unwrap();
    let key = DeviceAuthKey::generate().unwrap().public_key().unwrap();
    GrantSender::of_device(&account.account_id().unwrap(), &key)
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
    let sender = sender();
    let grants = [
        grant_with(&write_key(), b"public", 1),
        grant_with(&write_key(), b"private", 1),
    ];
    profile
        .store_linked_device_grants(&sender, &grants)
        .unwrap();
    let held = profile.received_grants().unwrap();
    assert_eq!(held.len(), 2);
    assert!(held.iter().all(|carried| carried.sender() == &sender));
}

#[test]
fn no_grant_is_stored_for_an_empty_list() {
    let (_directory, _lock, profile) = profile();
    profile.store_linked_device_grants(&sender(), &[]).unwrap();
    assert!(profile.received_grants().unwrap().is_empty());
}

#[test]
fn storing_the_same_grants_again_changes_nothing() {
    let (_directory, _lock, profile) = profile();
    let sender = sender();
    let key = write_key();
    let grants = [grant_with(&key, b"public", 1)];
    profile
        .store_linked_device_grants(&sender, &grants)
        .unwrap();
    profile
        .store_linked_device_grants(&sender, &grants)
        .unwrap();
    assert_eq!(profile.received_grants().unwrap().len(), 1);
}

#[test]
fn a_conflicting_grant_of_the_same_version_is_refused_and_the_first_stays() {
    let (_directory, _lock, profile) = profile();
    let sender = sender();
    profile
        .store_linked_device_grants(&sender, &[grant_with(&write_key(), b"public", 1)])
        .unwrap();
    let refused =
        profile.store_linked_device_grants(&sender, &[grant_with(&write_key(), b"public", 1)]);
    assert!(matches!(refused, Err(ProfileError::Store(_))));
    assert_eq!(profile.received_grants().unwrap().len(), 1);
}
