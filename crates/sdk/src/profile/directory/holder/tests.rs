// SPDX-License-Identifier: AGPL-3.0-only
//! The holder rule of a contact: a real account, a real signed `IdentityDoc` and
//! `DeviceList`, the contact made by the acceptance rules. Each test names one
//! way a device id can fail to have the holder a caller asks for.

use pigeon_core::{account::Account, registration::network_ids};
use pigeon_crypto::{
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::{RecordSigner, device_list::DeviceSet},
    mothers,
    registration_id::RegistrationId,
};

use super::same_holder;
use crate::contacts::{KnownTrust, Source, StoredContact, accept_from};

fn device(id: u8) -> DeviceId {
    DeviceId::new(id).unwrap()
}

fn key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// The contact the acceptance rules make of the first records of Alice, whose
/// `DeviceList` lists `devices`.
fn contact_listing(devices: &DeviceSet) -> StoredContact {
    let alice =
        Account::from_seed_bytes(mothers::provisioning_a(), RegistrationId::generate()).unwrap();
    let identity = alice.identity().unwrap();
    let identity_pq = alice.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let doc = signer
        .identity_doc(1, network_ids(&[b"public".to_vec()]).unwrap(), None)
        .unwrap();
    let list = crate::test_signing::device_list(&signer, 1, devices).unwrap();
    accept_from(
        Source::Served,
        None,
        KnownTrust::default(),
        &alice.account_id().unwrap(),
        &doc,
        &list,
    )
    .result
    .unwrap()
    .contact
}

/// Devices 3, 1 and 2 listed in that order, with the key of each, and a fourth
/// key listed under id 4 and revoked.
fn busy_set() -> (DeviceSet, [DeviceAuthPublicKey; 4]) {
    let keys = [key(), key(), key(), key()];
    let mut devices = DeviceSet::new();
    devices.add(device(3), keys[2]).unwrap();
    devices.add(device(1), keys[0]).unwrap();
    devices.add(device(2), keys[1]).unwrap();
    devices.add(device(4), keys[3]).unwrap();
    devices.revoke(&keys[3]).unwrap();
    (devices, keys)
}

#[test]
fn the_holder_of_an_id_is_its_active_key() {
    let (devices, keys) = busy_set();
    let contact = contact_listing(&devices);

    let holder = contact.holder_of(device(2)).unwrap();

    assert_eq!(holder.device_id(), device(2));
    assert_eq!(holder.key(), &keys[1]);
    assert_eq!(holder.account_id(), contact.account_id());
}

#[test]
fn an_id_nobody_listed_has_no_holder() {
    let (devices, _keys) = busy_set();

    assert!(contact_listing(&devices).holder_of(device(9)).is_none());
}

#[test]
fn an_id_whose_only_key_is_revoked_has_no_holder() {
    let (devices, _keys) = busy_set();

    assert!(contact_listing(&devices).holder_of(device(4)).is_none());
}

#[test]
fn the_holder_of_an_id_is_ensured_for_the_very_same_device() {
    let (devices, _keys) = busy_set();
    let contact = contact_listing(&devices);
    let device = contact.holder_of(device(3)).unwrap();

    assert_eq!(contact.ensure_holder(&device), Some(device));
}

#[test]
fn an_id_that_went_to_another_key_is_not_ensured_for_the_earlier_holder() {
    let (devices, keys) = busy_set();
    let earlier = contact_listing(&devices).holder_of(device(2)).unwrap();
    let mut later = DeviceSet::new();
    later.add(device(2), keys[1]).unwrap();
    later.revoke(&keys[1]).unwrap();
    later.add(device(2), key()).unwrap();
    let contact = contact_listing(&later);

    assert!(contact.holder_of(device(2)).is_some());
    assert!(contact.ensure_holder(&earlier).is_none());
}

#[test]
fn a_device_whose_id_has_no_holder_is_not_ensured() {
    let (devices, _keys) = busy_set();
    let revoked = {
        let mut earlier = DeviceSet::new();
        earlier.add(device(4), key()).unwrap();
        contact_listing(&earlier).holder_of(device(4)).unwrap()
    };

    assert!(contact_listing(&devices).ensure_holder(&revoked).is_none());
}

#[test]
fn every_active_holder_is_listed_ascending_by_id_and_a_revoked_one_is_left_out() {
    let (devices, keys) = busy_set();

    let holders = contact_listing(&devices).active_holders();

    let listed: Vec<_> = holders
        .iter()
        .map(|holder| (holder.device_id(), *holder.key()))
        .collect();
    assert_eq!(
        listed,
        vec![
            (device(1), keys[0]),
            (device(2), keys[1]),
            (device(3), keys[2])
        ]
    );
}

#[test]
fn two_holders_are_the_same_only_with_the_same_id_and_key() {
    let (devices, _keys) = busy_set();
    let contact = contact_listing(&devices);
    let first = contact.holder_of(device(1)).unwrap();
    let second = contact.holder_of(device(2)).unwrap();
    let mut other_key = DeviceSet::new();
    other_key.add(device(1), key()).unwrap();
    let another_key = contact_listing(&other_key).holder_of(device(1)).unwrap();

    assert!(same_holder(&first, &first));
    assert!(!same_holder(&first, &second));
    assert!(!same_holder(&first, &another_key));
}
