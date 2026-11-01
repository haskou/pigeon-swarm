// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::DeviceAuthKey,
    error::RecordError,
    identity_records::{
        AccountKeys,
        device_list::{DeviceStatus, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
    },
    registration_id::RegistrationId,
    seed::Seed,
};

use super::*;
use crate::registration::{FIRST_VERSION, network_ids};

const SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

fn account() -> Account {
    let seed = Seed::from_provisioning(SEED).unwrap();
    Account::for_device(seed, id(1), RegistrationId::generate())
}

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

fn key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

fn listing(entries: &[(u8, &DeviceAuthPublicKey)]) -> DeviceSet {
    let mut devices = DeviceSet::new();
    for (device_id, key) in entries {
        devices.add(id(*device_id), **key).unwrap();
    }
    devices
}

#[test]
fn the_revoked_key_is_listed_revoked_one_version_up_and_the_others_stay_active() {
    let account = account();
    let (own, other) = (key(), key());
    let listed = listing(&[(1, &own), (2, &other)]);
    let revoked = revoked_device_list(&account, &other, &listed, 4).unwrap();
    assert_eq!(revoked.version, 5);
    let verified =
        VerifiedDeviceList::verify(&revoked.bytes, &account_keys(&account), None).unwrap();
    assert_eq!(verified.version(), 5);
    assert_eq!(
        verified.devices().status(&other),
        Some(DeviceStatus::Revoked(id(2)))
    );
    assert_eq!(
        verified.devices().status(&own),
        Some(DeviceStatus::Active(id(1)))
    );
}

#[test]
fn a_key_the_list_does_not_hold_is_refused() {
    let account = account();
    let listed = listing(&[(1, &key())]);
    let stranger = key();
    let error = revoked_device_list(&account, &stranger, &listed, 4).err();
    assert_eq!(error, Some(CoreError::Record(RecordError::UnknownDevice)));
}

#[test]
fn a_floor_at_the_top_of_the_version_range_is_refused() {
    let account = account();
    let other = key();
    let listed = listing(&[(1, &key()), (2, &other)]);
    let error = revoked_device_list(&account, &other, &listed, u64::MAX).err();
    assert_eq!(
        error,
        Some(CoreError::Record(RecordError::VersionExhausted))
    );
}

#[test]
fn a_key_revoked_already_stays_revoked() {
    let account = account();
    let other = key();
    let mut listed = listing(&[(1, &key()), (2, &other)]);
    listed.revoke(&other).unwrap();
    let again = revoked_device_list(&account, &other, &listed, 7).unwrap();
    let verified = VerifiedDeviceList::verify(&again.bytes, &account_keys(&account), None).unwrap();
    assert_eq!(
        verified.devices().status(&other),
        Some(DeviceStatus::Revoked(id(2)))
    );
}
