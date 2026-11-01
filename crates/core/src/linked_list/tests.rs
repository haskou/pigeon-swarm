// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::{
    account::AccountId,
    device_auth::DeviceAuthKey,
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
fn the_new_key_is_listed_under_the_lowest_free_id_and_the_list_verifies() {
    let account = account();
    let own = key();
    let new = key();
    let listed = listing(&[(1, &own)]);
    let linked = linked_device_list(&account, &new, &listed, 4, &[]).unwrap();
    assert_eq!(linked.device_id, id(2));
    assert_eq!(linked.version, 5);
    assert_eq!(linked.signed.version(), 5);
    assert_eq!(linked.signed.intended_listing(), Some(new));
    assert_eq!(linked.signed.intended_revocations(), vec![]);
    let verified =
        VerifiedDeviceList::verify(linked.signed.bytes(), &account_keys(&account), None).unwrap();
    assert_eq!(verified.version(), 5);
    assert_eq!(
        verified.devices().status(&new),
        Some(DeviceStatus::Active(id(2)))
    );
    assert_eq!(
        verified.devices().status(&own),
        Some(DeviceStatus::Active(id(1)))
    );
}

#[test]
fn an_id_below_a_gap_is_reused_when_every_holder_of_it_is_revoked() {
    let account = account();
    let (first, second, third) = (key(), key(), key());
    let mut listed = listing(&[(1, &first), (2, &second), (3, &third)]);
    listed.revoke(&second).unwrap();
    let linked = linked_device_list(&account, &key(), &listed, 7, &[]).unwrap();
    assert_eq!(linked.device_id, id(2));
}

#[test]
fn a_revoked_key_stays_revoked_in_the_new_list() {
    let account = account();
    let (first, second) = (key(), key());
    let mut listed = listing(&[(1, &first), (2, &second)]);
    listed.revoke(&second).unwrap();
    let linked = linked_device_list(&account, &key(), &listed, 2, &[second]).unwrap();
    assert_eq!(linked.signed.intended_revocations(), vec![second]);
    let verified =
        VerifiedDeviceList::verify(linked.signed.bytes(), &account_keys(&account), None).unwrap();
    assert_eq!(
        verified.devices().status(&second),
        Some(DeviceStatus::Revoked(id(2)))
    );
}

#[test]
fn a_key_that_is_listed_already_is_refused() {
    let account = account();
    let known = key();
    let listed = listing(&[(1, &known)]);
    assert_eq!(
        linked_device_list(&account, &known, &listed, 1, &[]).err(),
        Some(CoreError::Record(RecordError::DeviceKeyKnown))
    );
}

#[test]
fn a_floor_without_a_successor_is_refused() {
    let account = account();
    assert_eq!(
        linked_device_list(&account, &key(), &DeviceSet::new(), u64::MAX, &[]).err(),
        Some(CoreError::Record(RecordError::VersionExhausted))
    );
}

#[test]
fn an_offered_key_the_listed_set_does_not_revoke_is_refused_and_nothing_is_signed() {
    let account = account();
    let (own, offered) = (key(), key());
    let listed = listing(&[(1, &own), (2, &offered)]);
    assert_eq!(
        linked_device_list(&account, &key(), &listed, 3, &[offered]).err(),
        Some(CoreError::Record(RecordError::UnknownDevice))
    );
}
