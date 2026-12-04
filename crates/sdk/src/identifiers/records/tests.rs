// SPDX-License-Identifier: AGPL-3.0-only
//! The verified records a client reads give the values of the lower records and
//! come back unchanged. What makes them verified (checks, signatures, versions)
//! is tested in `pigeon-crypto`; none of these types has a public constructor,
//! which the compile-fail cases `verified_records_made_by_hand` (the tuple
//! types) and `verified_identity_doc_made_by_hand` (the doc) hold.

use pigeon_crypto::{
    device::DeviceId as CryptoDeviceId, device_auth::DeviceAuthKey,
    device_auth::DeviceAuthPublicKey as CryptoDeviceAuthPublicKey, mothers,
};

use super::*;
use crate::test_type_probes::assert_no_from;

assert_no_from!(VerifiedIdentityDoc, CryptoVerifiedIdentityDoc);
assert_no_from!(VerifiedDeviceList, CryptoVerifiedDeviceList);
assert_no_from!(DeviceSet, CryptoDeviceSet);
assert_no_from!(RemoteDevice, CryptoRemoteDevice);

const FIRST: u8 = 1;
const SECOND: u8 = 2;
const THIRD: u8 = 3;

fn account() -> mothers::Account {
    mothers::Account::of(mothers::provisioning_a())
}

fn lower_id(number: u8) -> CryptoDeviceId {
    CryptoDeviceId::new(number).unwrap()
}

fn key() -> CryptoDeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// Two active devices, ids 1 and 2, and a revoked third.
fn lower_devices() -> (CryptoDeviceSet, [CryptoDeviceAuthPublicKey; 3]) {
    let keys = [key(), key(), key()];
    let mut devices = CryptoDeviceSet::new();
    for (number, key) in [FIRST, SECOND, THIRD].into_iter().zip(keys) {
        devices.add(lower_id(number), key).unwrap();
    }
    devices.revoke(&keys[2]).unwrap();
    (devices, keys)
}

fn lower_doc() -> CryptoVerifiedIdentityDoc {
    let account = account();
    CryptoVerifiedIdentityDoc::verify(
        &account.doc(3, &["public", "private"]),
        account.keys().account_id(),
        None,
        None,
    )
    .unwrap()
}

fn lower_list(devices: &CryptoDeviceSet) -> CryptoVerifiedDeviceList {
    let account = account();
    CryptoVerifiedDeviceList::verify(&account.device_list(2, devices), account.keys(), None)
        .unwrap()
}

#[test]
fn an_identity_doc_of_the_lower_crate_comes_back_unchanged_and_gives_its_values() {
    let lower = lower_doc();
    let doc = VerifiedIdentityDoc::from_crypto(lower.clone());
    assert_eq!(doc.as_crypto(), &lower);
    assert_eq!(doc.version(), 3);
    assert_eq!(doc.keys().as_crypto(), lower.keys());
    assert_eq!(format!("{doc:?}"), format!("{lower:?}"));
}

#[test]
fn the_networks_of_a_doc_are_those_of_the_lower_doc_in_the_same_order() {
    let lower = lower_doc();
    let networks = VerifiedIdentityDoc::from_crypto(lower.clone()).network_ids();
    let names: Vec<&[u8]> = networks.iter().map(NetworkId::as_bytes).collect();
    assert_eq!(names, [b"private".as_slice(), b"public".as_slice()]);
    for (network, lower) in networks.iter().zip(lower.network_ids()) {
        assert_eq!(network.as_proto(), lower);
    }
}

#[test]
fn a_device_list_of_the_lower_crate_comes_back_unchanged_and_gives_its_values() {
    let (devices, _) = lower_devices();
    let lower = lower_list(&devices);
    let list = VerifiedDeviceList::from_crypto(lower.clone());
    assert_eq!(list.as_crypto(), &lower);
    assert_eq!(list.version(), 2);
    assert_eq!(list.account_id().as_crypto(), lower.account_id());
    assert_eq!(list.devices().as_crypto(), lower.devices());
    assert_eq!(format!("{list:?}"), format!("{lower:?}"));
}

#[test]
fn the_active_device_of_an_id_is_the_device_the_lower_list_names_and_none_for_the_others() {
    let (devices, keys) = lower_devices();
    let lower = lower_list(&devices);
    let list = VerifiedDeviceList::from_crypto(lower.clone());
    for (number, key) in [(FIRST, keys[0]), (SECOND, keys[1])] {
        let device = list.active_device(DeviceId::new(number).unwrap()).unwrap();
        assert_eq!(
            device.as_crypto(),
            &lower.active_device(lower_id(number)).unwrap()
        );
        assert_eq!(device.device_id().get(), number);
        assert_eq!(device.key().to_crypto(), key);
        assert_eq!(device.account_id(), list.account_id());
    }
    assert!(list.active_device(DeviceId::new(THIRD).unwrap()).is_none());
    assert!(list.active_device(DeviceId::new(4).unwrap()).is_none());
}

#[test]
fn a_device_of_the_lower_crate_comes_back_unchanged() {
    let (devices, _) = lower_devices();
    let lower = lower_list(&devices).active_device(lower_id(FIRST)).unwrap();
    let device = RemoteDevice::from_crypto(lower);
    assert_eq!(device.as_crypto(), &lower);
    assert_eq!(format!("{device:?}"), format!("{lower:?}"));
}

#[test]
fn a_device_set_answers_as_the_lower_set_does() {
    let (lower, keys) = lower_devices();
    let set = DeviceSet::from_crypto(lower.clone());
    assert_eq!(set.as_crypto(), &lower);
    assert_eq!(
        set.active_key(DeviceId::new(FIRST).unwrap())
            .unwrap()
            .to_crypto(),
        keys[0]
    );
    assert!(set.active_key(DeviceId::new(THIRD).unwrap()).is_none());
    let active: Vec<_> = set
        .active()
        .into_iter()
        .map(|(id, key)| (id.to_crypto(), key.to_crypto()))
        .collect();
    assert_eq!(active, lower.active());
    let revoked: Vec<_> = set
        .revoked()
        .into_iter()
        .map(DeviceAuthPublicKey::to_crypto)
        .collect();
    assert_eq!(revoked, lower.revoked());
    assert_eq!(revoked, [keys[2]]);
    assert_eq!(format!("{set:?}"), format!("{lower:?}"));
}
