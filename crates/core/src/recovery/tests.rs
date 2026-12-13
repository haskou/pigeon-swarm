// SPDX-License-Identifier: AGPL-3.0-only
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    device::DeviceId,
    device_auth::DeviceAuthKey,
    device_bundle::VerifiedDeviceBundle,
    identity_records::{
        AccountKeys, RecordSigner, device_list::VerifiedDeviceList,
        identity_doc::VerifiedIdentityDoc,
    },
    registration_id::RegistrationId,
};

use super::*;
use crate::{
    account::Account,
    registration::{FIRST_VERSION, first_records_for_tests, network_ids},
};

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
    let seed = crate::test_seed::from_provisioning(SEED).unwrap();
    Account::for_device(seed, id(device_id), RegistrationId::generate())
}

/// The keys of the account, from a verified `IdentityDoc` as a receiver has them.
fn account_keys(account: &Account) -> AccountKeys {
    let identity = account.identity().unwrap();
    let identity_pq = account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let bytes = signer
        .identity_doc(
            FIRST_VERSION,
            network_ids(&[b"public".to_vec()]).unwrap(),
            None,
        )
        .unwrap();
    let account_id: AccountId = account.account_id().unwrap();
    VerifiedIdentityDoc::verify(&bytes, &account_id, None, None)
        .unwrap()
        .keys()
        .clone()
}

#[test]
fn the_bundle_verifies_for_the_device_under_the_id_and_registration_id_of_the_account() {
    let account = account_as(3);
    let device_key = DeviceAuthKey::generate_for_tests().unwrap();
    let keys = account_keys(&account);
    let records = first_records_for_tests(
        &account,
        &device_key,
        network_ids(&[b"public".to_vec()]).unwrap(),
        &TestClock,
    )
    .unwrap();
    let list = VerifiedDeviceList::verify(&records.device_list, &keys, None).unwrap();
    let device = list.active_device(id(3)).unwrap();

    let bundle = recovery_bundle(
        &account.signing_device(&device_key).unwrap(),
        FIRST_VERSION,
        &TestClock,
    )
    .unwrap();

    assert_eq!(bundle.device_bundle.device_id, 3);
    assert_eq!(bundle.device_bundle.version, FIRST_VERSION);
    assert_eq!(
        bundle.device_bundle.registration_id,
        account.registration_id().get()
    );
    VerifiedDeviceBundle::verify(&bundle.device_bundle, &keys, &device).unwrap();
}

#[test]
fn the_bundle_is_signed_at_the_version_asked_for() {
    let account = account_as(3);
    let device_key = DeviceAuthKey::generate_for_tests().unwrap();
    let keys = account_keys(&account);

    let bundle =
        recovery_bundle(&account.signing_device(&device_key).unwrap(), 7, &TestClock).unwrap();

    assert_eq!(bundle.device_bundle.version, 7);
    assert_eq!(bundle.device_bundle.device_id, 3);
    let records = first_records_for_tests(
        &account,
        &device_key,
        network_ids(&[b"public".to_vec()]).unwrap(),
        &TestClock,
    )
    .unwrap();
    let list = VerifiedDeviceList::verify(&records.device_list, &keys, None).unwrap();
    let device = list.active_device(id(3)).unwrap();
    VerifiedDeviceBundle::verify(&bundle.device_bundle, &keys, &device).unwrap();
}
