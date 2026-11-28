// SPDX-License-Identifier: AGPL-3.0-only
//! `PublishBundle` (ADR 0014 sections 2.5, 2.6, 2.9 and 2.13, "Writers" and
//! "Floors"): who may write a bundle, the order of the checks, and the version
//! floor.

use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::device_bundle::VerifiedDeviceBundle;
use pigeon_crypto::error::DirectoryError;
use pigeon_proto::directory::DeviceBundle;

use super::test_support::{
    Device, Node, bundle_bytes, revoking, set_of, standby_and_active, users_limits,
};
use super::{BundleFetchOutcome, BundlePublishOutcome, BundleStore as _};
use crate::records::RecordStoreError;
use crate::records::device_list::DeviceListStore as _;
use crate::records::identity_doc::IdentityDocStore as _;
use crate::records::refusal::Refusal;

/// Alice with device 1 active and a list stored.
fn node_with_device() -> (Node, Device) {
    let node = Node::new();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    (node, device)
}

fn refused(refusal: Refusal) -> BundlePublishOutcome {
    BundlePublishOutcome::Refused(refusal)
}

#[test]
fn a_bundle_of_the_active_holder_is_stored_and_served_unchanged() {
    let (node, device) = node_with_device();
    let record = node.publish_bundle(&device, 3);
    assert_eq!(node.stored_bundle(1), Some(record.clone()));
    let BundleFetchOutcome::Served { bundle, .. } = node.fetch(1, None, 0) else {
        panic!("the bundle is served");
    };
    assert_eq!(bundle, record);
}

#[test]
fn the_served_bundle_verifies_for_a_client_under_the_active_key() {
    let (node, device) = node_with_device();
    node.publish_bundle(&device, 1);
    let BundleFetchOutcome::Served { bundle, .. } = node.fetch(1, None, 0) else {
        panic!("the bundle is served");
    };
    let active = node
        .lists
        .join(&node.alice.account_id_bytes())
        .unwrap()
        .and_then(|join| join.active_device(device.device_id()))
        .unwrap();
    let decoded = DeviceBundle::decode(&bundle).unwrap();
    let verified = VerifiedDeviceBundle::verify_gated(
        &decoded,
        node.alice.keys(),
        &active,
        &mut node.gate.slot(),
    )
    .unwrap();
    assert_eq!(verified.version(), 1);
}

#[test]
fn a_byte_identical_retry_is_answered_as_applied_and_changes_nothing() {
    let (node, device) = node_with_device();
    let record = node.publish_bundle(&device, 5);
    assert_eq!(
        node.store.publish_bundle(&record).unwrap(),
        BundlePublishOutcome::Identical { version: 5 }
    );
    assert_eq!(node.stored_bundle(1), Some(record));
}

#[test]
fn a_higher_version_replaces_the_bundle() {
    let (node, device) = node_with_device();
    node.publish_bundle(&device, 5);
    let newer = node.publish_bundle(&device, 6);
    assert_eq!(node.stored_bundle(1), Some(newer));
}

#[test]
fn a_lower_version_is_stale_and_says_the_floor() {
    let (node, device) = node_with_device();
    let kept = node.publish_bundle(&device, 5);
    let lower = bundle_bytes(&node.alice, &device, 4);
    assert_eq!(
        node.store.publish_bundle(&lower).unwrap(),
        BundlePublishOutcome::Stale { current: 5 }
    );
    assert_eq!(node.stored_bundle(1), Some(kept));
}

#[test]
fn an_equal_version_with_other_bytes_is_stale() {
    let (node, device) = node_with_device();
    let kept = node.publish_bundle(&device, 5);
    // Other prekeys, same version: other bytes.
    let other = bundle_bytes(&node.alice, &device, 5);
    assert_ne!(other, kept);
    assert_eq!(
        node.store.publish_bundle(&other).unwrap(),
        BundlePublishOutcome::Stale { current: 5 }
    );
}

#[test]
fn the_highest_version_has_no_successor() {
    let (node, device) = node_with_device();
    node.publish_bundle(&device, u64::MAX);
    let again = bundle_bytes(&node.alice, &device, u64::MAX);
    assert_eq!(
        node.store.publish_bundle(&again).unwrap(),
        BundlePublishOutcome::Stale { current: u64::MAX }
    );
}

#[test]
fn a_stale_bundle_with_a_bad_signature_does_not_reveal_the_floor() {
    let (node, device) = node_with_device();
    node.publish_bundle(&device, 5);
    // Version 4 (stale) signed by a key that is not the device's.
    let mallory = DeviceAuthKey::generate_for_tests().unwrap();
    let mut forged = DeviceBundle::decode(&bundle_bytes(&node.alice, &device, 4)).unwrap();
    forged.signature = *mallory.sign(&forged.signed_message()).unwrap().as_bytes();
    assert_eq!(
        node.store
            .publish_bundle(&forged.encode().unwrap())
            .unwrap(),
        refused(Refusal::Invalid(DirectoryError::InvalidSignature))
    );
}

#[test]
fn the_floor_survives_a_restart() {
    let (node, device) = node_with_device();
    node.publish_bundle(&device, 5);
    let restarted = node.restarted_store(users_limits());
    let lower = bundle_bytes(&node.alice, &device, 2);
    assert_eq!(
        restarted.publish_bundle(&lower).unwrap(),
        BundlePublishOutcome::Stale { current: 5 }
    );
}

#[test]
fn a_bundle_for_an_account_without_an_identity_doc_is_unknown_account() {
    let node = Node::new();
    let device = Device::new(1);
    let record = bundle_bytes(&node.bob, &device, 1);
    assert!(
        node.docs
            .remove_account(&node.bob.account_id_bytes())
            .unwrap()
    );
    assert_eq!(
        node.store.publish_bundle(&record).unwrap(),
        refused(Refusal::UnknownAccount)
    );
}

#[test]
fn a_bundle_before_any_device_list_is_device_not_active() {
    let node = Node::new();
    let device = Device::new(1);
    let record = bundle_bytes(&node.alice, &device, 1);
    assert_eq!(
        node.store.publish_bundle(&record).unwrap(),
        refused(Refusal::DeviceNotActive)
    );
}

#[test]
fn a_bundle_from_a_key_not_in_the_list_is_device_not_active() {
    let (node, _listed) = node_with_device();
    let outsider = Device::new(1);
    let record = bundle_bytes(&node.alice, &outsider, 1);
    assert_eq!(
        node.store.publish_bundle(&record).unwrap(),
        refused(Refusal::DeviceNotActive)
    );
}

#[test]
fn a_bundle_for_a_device_id_without_a_holder_is_device_not_active() {
    let (node, _listed) = node_with_device();
    let record = bundle_bytes(&node.alice, &Device::new(2), 1);
    assert_eq!(
        node.store.publish_bundle(&record).unwrap(),
        refused(Refusal::DeviceNotActive)
    );
}

#[test]
fn a_bundle_from_a_revoked_key_is_device_not_active_even_if_the_id_is_reused() {
    let node = Node::new();
    let (old, new) = (Device::new(1), Device::new(1));
    node.alice_list(1, &set_of(&[&old]));
    let mut devices = revoking(set_of(&[&old]), &old);
    devices.add(new.device_id(), new.public).unwrap();
    node.alice_list(2, &devices);
    // The old holder still holds the identity's prekey signatures.
    let record = bundle_bytes(&node.alice, &old, 9);
    assert_eq!(
        node.store.publish_bundle(&record).unwrap(),
        refused(Refusal::DeviceNotActive)
    );
    node.publish_bundle(&new, 1);
}

#[test]
fn a_bundle_from_a_standby_key_is_device_not_active_and_stores_nothing() {
    let node = Node::new();
    let (standby, active, devices) = standby_and_active(1);
    node.alice_list(1, &devices);
    let record = bundle_bytes(&node.alice, &standby, 1);
    assert_eq!(
        node.store.publish_bundle(&record).unwrap(),
        refused(Refusal::DeviceNotActive)
    );
    assert_eq!(node.stored_bundle(1), None);
    assert_eq!(node.rows("device_bundles", &node.alice), 0);
    // The key that holds the id is not affected.
    node.publish_bundle(&active, 1);
}

#[test]
fn a_bundle_for_another_account_signed_by_a_device_of_this_account_is_refused() {
    let node = Node::new();
    let (alices, bobs) = (Device::new(1), Device::new(1));
    node.alice_list(1, &set_of(&[&alices]));
    node.bob_list(1, &set_of(&[&bobs]));
    // Bob's account id and identity, Alice's device 1 key: not the key that
    // holds device 1 in Bob's list.
    let record = bundle_bytes(&node.bob, &alices, 1);
    assert_eq!(
        node.store.publish_bundle(&record).unwrap(),
        refused(Refusal::DeviceNotActive)
    );
    // Bob's own bundle with the signature of Alice's device 1 key.
    let mut forged = DeviceBundle::decode(&bundle_bytes(&node.bob, &bobs, 1)).unwrap();
    forged.signature = *alices
        .key
        .sign(&forged.signed_message())
        .unwrap()
        .as_bytes();
    assert_eq!(
        node.store
            .publish_bundle(&forged.encode().unwrap())
            .unwrap(),
        refused(Refusal::Invalid(DirectoryError::InvalidSignature))
    );
    assert_eq!(node.rows("device_bundles", &node.alice), 0);
    assert_eq!(node.rows("device_bundles", &node.bob), 0);
}

#[test]
fn a_bundle_signed_with_another_devices_key_is_invalid() {
    let node = Node::new();
    let (first, second) = (Device::new(1), Device::new(2));
    node.alice_list(1, &set_of(&[&first, &second]));
    // Claims device 1 and its key, signed by device 2's key.
    let mut bundle = DeviceBundle::decode(&bundle_bytes(&node.alice, &first, 1)).unwrap();
    bundle.signature = *second
        .key
        .sign(&bundle.signed_message())
        .unwrap()
        .as_bytes();
    assert_eq!(
        node.store
            .publish_bundle(&bundle.encode().unwrap())
            .unwrap(),
        refused(Refusal::Invalid(DirectoryError::InvalidSignature))
    );
}

#[test]
fn a_bundle_that_is_not_canonical_is_invalid_and_stores_nothing() {
    let (node, device) = node_with_device();
    let mut record = bundle_bytes(&node.alice, &device, 1);
    record.push(0);
    assert!(matches!(
        node.store.publish_bundle(&record).unwrap(),
        BundlePublishOutcome::Refused(Refusal::Invalid(DirectoryError::Encoding(_)))
    ));
    assert_eq!(node.stored_bundle(1), None);
}

#[test]
fn a_corrupt_join_refuses_the_write_and_stores_nothing() {
    let (node, device) = node_with_device();
    node.raw()
        .execute("UPDATE device_lists SET join_state = x'00'", [])
        .unwrap();
    let record = bundle_bytes(&node.alice, &device, 1);
    assert!(matches!(
        node.store.publish_bundle(&record),
        Err(RecordStoreError::CorruptJoin(_))
    ));
    assert_eq!(node.stored_bundle(1), None);
}

#[test]
fn a_bundle_left_by_a_key_that_is_no_longer_active_is_not_served_and_is_no_floor() {
    let node = Node::new();
    let (old, new) = (Device::new(1), Device::new(1));
    node.alice_list(1, &set_of(&[&old]));
    node.publish_bundle(&old, 90);
    // The purge lost a race against a write: the list changes, the row stays.
    let mut devices = revoking(set_of(&[&old]), &old);
    devices.add(new.device_id(), new.public).unwrap();
    let list = node.alice_list_bytes(2, &devices);
    let raw = node.raw();
    let saved: (Vec<u8>, Vec<u8>) = raw
        .query_row("SELECT writer_key, record FROM device_bundles", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap();
    assert!(matches!(
        node.lists.publish(&list).unwrap(),
        crate::records::device_list::PublishOutcome::Accepted { .. }
    ));
    raw.execute(
        "INSERT INTO device_bundles (account_id, device_id, writer_key, record)
         VALUES (?1, 1, ?2, ?3)",
        rusqlite::params![node.alice.account_id_bytes().as_slice(), saved.0, saved.1],
    )
    .unwrap();

    assert_eq!(node.fetch(1, None, 0), BundleFetchOutcome::NotFound);
    // The new holder starts at a version below the old row's: no inherited floor.
    let record = node.publish_bundle(&new, 1);
    assert_eq!(node.stored_bundle(1), Some(record));
}
