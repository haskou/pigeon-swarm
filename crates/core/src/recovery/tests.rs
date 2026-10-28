// SPDX-License-Identifier: AGPL-3.0-only
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_bundle::VerifiedDeviceBundle,
    error::RecordError,
    identity_records::{
        AccountKeys, RecordSigner,
        device_list::{DeviceSet, DeviceStatus, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
    },
    registration_id::RegistrationId,
    seed::Seed,
};

use super::*;
use crate::registration::{FIRST_VERSION, network_ids};

const SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_hours(500_000)
    }
}

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

fn account_as(device_id: u8) -> Account {
    let seed = Seed::from_provisioning(SEED).unwrap();
    Account::for_device(seed, id(device_id), RegistrationId::generate())
}

/// The keys of the account, from a verified `IdentityDoc` as a receiver has them.
fn account_keys(account: &Account) -> AccountKeys {
    let identity = account.identity().unwrap();
    let identity_pq = account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let bytes = signer
        .identity_doc(FIRST_VERSION, network_ids(&[b"public".to_vec()]).unwrap())
        .unwrap();
    let account_id: AccountId = account.account_id().unwrap();
    VerifiedIdentityDoc::verify(&bytes, &account_id, None, None)
        .unwrap()
        .keys()
        .clone()
}

fn key() -> pigeon_crypto::device_auth::DeviceAuthPublicKey {
    DeviceAuthKey::generate().unwrap().public_key().unwrap()
}

#[test]
fn the_new_list_keeps_every_listed_device_and_adds_the_new_key_under_its_id() {
    let account = account_as(2);
    let device_key = DeviceAuthKey::generate().unwrap();
    let (first, revoked) = (key(), key());
    let mut listed = DeviceSet::new();
    listed.add(id(1), first).unwrap();
    listed.add(id(3), revoked).unwrap();
    listed.revoke(&revoked).unwrap();

    let (bytes, version) = recovery_device_list(&account, &device_key, &listed, 4).unwrap();

    assert_eq!(version, 5);
    let verified = VerifiedDeviceList::verify(&bytes, &account_keys(&account), None).unwrap();
    assert_eq!(verified.version(), 5);
    let devices = verified.devices();
    assert_eq!(devices.status(&first), Some(DeviceStatus::Active(id(1))));
    assert_eq!(devices.status(&revoked), Some(DeviceStatus::Revoked(id(3))));
    assert_eq!(
        devices.active_key(id(2)),
        Some(device_key.public_key().unwrap())
    );
}

#[test]
fn the_new_list_is_newer_than_the_list_it_was_built_from() {
    let account = account_as(2);
    let device_key = DeviceAuthKey::generate().unwrap();
    let mut listed = DeviceSet::new();
    listed.add(id(1), key()).unwrap();
    let keys = account_keys(&account);
    // A verifier that holds the fetched list at version 7 accepts the new one.
    let identity = account.identity().unwrap();
    let identity_pq = account.identity_pq().unwrap();
    let fetched = RecordSigner::new(&identity, &identity_pq)
        .unwrap()
        .device_list(7, &listed)
        .unwrap();
    let known = VerifiedDeviceList::verify(&fetched, &keys, None).unwrap();

    let (bytes, _) = recovery_device_list(&account, &device_key, &listed, 7).unwrap();

    assert!(VerifiedDeviceList::verify(&bytes, &keys, Some(&known)).is_ok());
}

#[test]
fn a_floor_above_the_fetched_version_gives_a_version_above_the_floor() {
    let account = account_as(1);
    let device_key = DeviceAuthKey::generate().unwrap();
    let (_, version) = recovery_device_list(&account, &device_key, &DeviceSet::new(), 41).unwrap();
    assert_eq!(version, 42);
}

#[test]
fn an_account_with_no_list_yet_gets_the_first_version() {
    let account = account_as(1);
    let device_key = DeviceAuthKey::generate().unwrap();
    let (_, version) = recovery_device_list(&account, &device_key, &DeviceSet::new(), 0).unwrap();
    assert_eq!(version, FIRST_VERSION);
}

#[test]
fn an_id_that_an_active_key_holds_is_refused() {
    let account = account_as(2);
    let device_key = DeviceAuthKey::generate().unwrap();
    let mut listed = DeviceSet::new();
    listed.add(id(2), key()).unwrap();
    let result = recovery_device_list(&account, &device_key, &listed, 1);
    assert!(matches!(
        result,
        Err(CoreError::Record(RecordError::DeviceIdTaken(2)))
    ));
}

#[test]
fn a_key_that_is_listed_already_is_refused() {
    let account = account_as(2);
    let device_key = DeviceAuthKey::generate().unwrap();
    let mut listed = DeviceSet::new();
    listed.add(id(1), device_key.public_key().unwrap()).unwrap();
    let result = recovery_device_list(&account, &device_key, &listed, 1);
    assert!(matches!(
        result,
        Err(CoreError::Record(RecordError::DeviceKeyKnown))
    ));
}

#[test]
fn a_floor_without_a_successor_is_refused() {
    let account = account_as(1);
    let device_key = DeviceAuthKey::generate().unwrap();
    let result = recovery_device_list(&account, &device_key, &DeviceSet::new(), u64::MAX);
    assert!(matches!(
        result,
        Err(CoreError::Record(RecordError::VersionExhausted))
    ));
}

#[test]
fn the_bundle_verifies_for_the_device_under_the_id_and_registration_id_of_the_account() {
    let account = account_as(3);
    let device_key = DeviceAuthKey::generate().unwrap();
    let keys = account_keys(&account);
    let (list_bytes, _) =
        recovery_device_list(&account, &device_key, &DeviceSet::new(), 0).unwrap();
    let list = VerifiedDeviceList::verify(&list_bytes, &keys, None).unwrap();
    let device = list.active_device(id(3)).unwrap();

    let bundle = recovery_bundle(&account, &device_key, &TestClock).unwrap();

    assert_eq!(bundle.device_bundle.device_id, 3);
    assert_eq!(bundle.device_bundle.version, FIRST_VERSION);
    assert_eq!(
        bundle.device_bundle.registration_id,
        account.registration_id().get()
    );
    VerifiedDeviceBundle::verify(&bundle.device_bundle, &keys, &device).unwrap();
}
