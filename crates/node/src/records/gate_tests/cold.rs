// SPDX-License-Identifier: AGPL-3.0-only
//! A request whose account has no keys in memory holds one permit for the cold
//! lookup of the keys and the verification of its record together (holder note
//! E9; SL review of PS-397, F5). The gate has one permit and one place: a
//! second slot under the first would wait for its own request, so the request
//! would never finish, and the hang guard fails the test.

use super::support::{cold_stores, publish_within_the_guard, tiny_node};
use crate::records::RecordPublishOutcome;
use crate::records::bundle::test_support::{Device, bundle_bytes, fresh_keys, set_of};
use crate::records::bundle::{BundlePublishOutcome, BundleStore as _};
use crate::records::device_list::{DeviceListStore as _, PublishOutcome};
use crate::records::prekeys::PrekeyPublishOutcome;
use crate::records::profile::{ProfileStore as _, SqliteProfileStore};

#[test]
fn a_bundle_with_a_cold_key_cache_holds_one_permit_for_the_lookup_and_the_verification() {
    let node = tiny_node();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    let update = bundle_bytes(&node.alice, &device, 1);
    let cold = cold_stores(&node);

    let (outcome, permits_out) = publish_within_the_guard(&node.gate, move || {
        cold.bundles.publish_bundle(&update).unwrap()
    });

    assert_eq!(outcome, BundlePublishOutcome::Accepted { version: 1 });
    assert_eq!(permits_out, 1);
    assert_eq!(node.gate.permits_out_for_tests(), 0);
}

#[test]
fn a_prekey_batch_with_a_cold_key_cache_holds_one_permit_for_the_lookup_and_the_verification() {
    let node = tiny_node();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    node.publish_bundle(&device, 1);
    let request = node.batch(&device, 1, fresh_keys(3));
    let cold = cold_stores(&node);

    let (outcome, permits_out) = publish_within_the_guard(&node.gate, move || {
        cold.bundles.publish_prekeys(&request).unwrap()
    });

    assert!(matches!(
        outcome,
        PrekeyPublishOutcome::Stored { stored: 3, .. }
    ));
    assert_eq!(permits_out, 1);
    assert_eq!(node.gate.permits_out_for_tests(), 0);
}

#[test]
fn a_profile_with_a_cold_key_cache_holds_one_permit_for_the_lookup_and_the_verification() {
    let node = tiny_node();
    let cold = cold_stores(&node);
    let profiles =
        SqliteProfileStore::open(&node.path, cold.docs.clone(), node.gate.clone()).unwrap();
    let update = node.alice.profile(1, "Alice");

    let (outcome, permits_out) =
        publish_within_the_guard(&node.gate, move || profiles.publish(&update).unwrap());

    assert_eq!(outcome, RecordPublishOutcome::Accepted { version: 1 });
    assert_eq!(permits_out, 1);
    assert_eq!(node.gate.permits_out_for_tests(), 0);
}

#[test]
fn a_device_list_with_a_cold_key_cache_holds_one_permit_for_the_lookup_and_the_verification() {
    let node = tiny_node();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    let update = node.alice.list(2, &set_of(&[&device]));
    let cold = cold_stores(&node);

    let (outcome, permits_out) =
        publish_within_the_guard(&node.gate, move || cold.lists.publish(&update).unwrap());

    assert_eq!(outcome, PublishOutcome::Accepted { version: 2 });
    assert_eq!(permits_out, 1);
    assert_eq!(node.gate.permits_out_for_tests(), 0);
}
