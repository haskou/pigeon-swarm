// SPDX-License-Identifier: AGPL-3.0-only
//! A request whose answer needs a signature check takes one permit, and a full
//! gate drops it: the request ends with no answer, nothing is stored, no floor
//! moves and no signature is checked. After the gate
//! empties, the same request is taken, so nothing was decided on the way.

use std::sync::Arc;

use super::support::{
    LIMIT, QUEUE, Saturated, assert_busy, assert_no_signature_checked, gate_of, reset_counts,
    saturate, tiny_node,
};
use crate::records::RecordPublishOutcome;
use crate::records::bundle::test_support::{
    Device, Node, bundle_bytes, fresh_keys, revoking, set_of,
};
use crate::records::bundle::{BundleFetchOutcome, BundlePublishOutcome, BundleStore as _};
use crate::records::device_list::{DeviceListStore as _, PublishOutcome};
use crate::records::fixtures::{Directory, open_admission};
use crate::records::identity_doc::{IdentityDocStore as _, SqliteIdentityDocStore};
use crate::records::prekeys::PrekeyPublishOutcome;
use crate::records::profile::{ProfileStore as _, SqliteProfileStore};

/// The network the open node of these tests serves.
const SERVED: &str = "public";

/// Alice's device 1, listed, on a node with the small gate.
fn node_with_listed_device() -> (Node, Device) {
    let node = tiny_node();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    (node, device)
}

/// The bundle of Alice's device 1 as the node serves it now.
fn served_bundle(node: &Node) -> Vec<u8> {
    match node.fetch(1, None, 0) {
        BundleFetchOutcome::Served { bundle, .. } => bundle,
        BundleFetchOutcome::NotFound => panic!("the node serves no bundle"),
    }
}

#[test]
fn an_identity_doc_above_the_floor_is_dropped_by_a_full_gate_and_the_floor_stays() {
    let node = tiny_node();
    let alice = node.alice.account_id_bytes();
    let stored = node.docs.fetch(&alice).unwrap();
    let update = node.alice.doc(2, &[]);
    let saturated = saturate(&node);
    reset_counts();

    let result = node.docs.publish(&update);

    assert_busy(&result);
    assert_no_signature_checked();
    assert_eq!(node.docs.fetch(&alice).unwrap(), stored);
    drop(saturated);
    assert_eq!(
        node.docs.publish(&update).unwrap(),
        RecordPublishOutcome::Accepted { version: 2 }
    );
}

#[test]
fn a_first_identity_doc_with_a_free_place_is_dropped_by_a_full_gate_and_takes_no_place() {
    let gate = gate_of(LIMIT, QUEUE);
    let node = Directory::with_gate(open_admission(2, &[SERVED]), gate.clone());
    let alice = node.alice.account_id_bytes();
    let first = node.alice.doc(1, &[SERVED]);
    let saturated = Saturated::of(
        &gate,
        LIMIT,
        QUEUE,
        node.alice.keys(),
        &node.alice.profile(1, "holder"),
    );
    reset_counts();

    let result = node.docs.publish_from_client(&first);

    assert_busy(&result);
    assert_no_signature_checked();
    assert_eq!(node.docs.fetch(&alice).unwrap(), None);
    let admitted: i64 = node
        .raw()
        .query_row("SELECT count(*) FROM admitted_identities", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(admitted, 0);
    drop(saturated);
    assert_eq!(
        node.docs.publish_from_client(&first).unwrap(),
        RecordPublishOutcome::Accepted { version: 1 }
    );
}

#[test]
fn a_profile_above_the_floor_is_dropped_by_a_full_gate_and_the_floor_stays() {
    let node = tiny_node();
    let profiles =
        SqliteProfileStore::open(&node.path, node.docs.clone(), node.gate.clone()).unwrap();
    let alice = node.alice.account_id_bytes();
    let first = node.alice.profile(1, "First");
    assert_eq!(
        profiles.publish(&first).unwrap(),
        RecordPublishOutcome::Accepted { version: 1 }
    );
    let update = node.alice.profile(2, "Second");
    let saturated = saturate(&node);
    reset_counts();

    let result = profiles.publish(&update);

    assert_busy(&result);
    assert_no_signature_checked();
    assert_eq!(profiles.fetch(&alice).unwrap(), Some(first));
    drop(saturated);
    assert_eq!(
        profiles.publish(&update).unwrap(),
        RecordPublishOutcome::Accepted { version: 2 }
    );
}

#[test]
fn a_device_list_above_the_floor_is_dropped_by_a_full_gate_and_the_floor_stays() {
    let (node, device) = node_with_listed_device();
    let alice = node.alice.account_id_bytes();
    let stored = node.lists.fetch(&alice).unwrap();
    let update = node.alice.device_list(2, &set_of(&[&device]));
    let saturated = saturate(&node);
    reset_counts();

    let result = node.lists.publish(&update);

    assert_busy(&result);
    assert_no_signature_checked();
    assert_eq!(node.lists.fetch(&alice).unwrap(), stored);
    drop(saturated);
    assert_eq!(
        node.lists.publish(&update).unwrap(),
        PublishOutcome::Accepted { version: 2 }
    );
}

#[test]
fn a_device_bundle_is_dropped_by_a_full_gate_and_the_floor_stays() {
    let (node, device) = node_with_listed_device();
    let first = node.publish_bundle(&device, 1);
    let update = bundle_bytes(&node.alice, &device, 2);
    let saturated = saturate(&node);
    reset_counts();

    let result = node.store.publish_bundle(&update);

    assert_busy(&result);
    assert_no_signature_checked();
    assert_eq!(served_bundle(&node), first);
    drop(saturated);
    assert_eq!(
        node.store.publish_bundle(&update).unwrap(),
        BundlePublishOutcome::Accepted { version: 2 }
    );
}

#[test]
fn a_prekey_batch_is_dropped_by_a_full_gate_and_stores_no_key() {
    let (node, device) = node_with_listed_device();
    node.publish_bundle(&device, 1);
    let request = node.batch(&device, 1, fresh_keys(3));
    let saturated = saturate(&node);
    reset_counts();

    let result = node.store.publish_prekeys(&request);

    assert_busy(&result);
    assert_no_signature_checked();
    drop(saturated);
    // The retry finds an empty pool: the dropped batch left no key behind.
    assert!(matches!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Stored { stored: 3, .. }
    ));
}

#[test]
fn a_device_list_refused_as_conflict_verifies_under_a_permit_and_is_dropped_by_a_full_gate() {
    let node = tiny_node();
    let (first, revoked, rival) = (Device::new(1), Device::new(2), Device::new(3));
    let everyone = || set_of(&[&first, &revoked, &rival]);
    node.alice_list(1, &everyone());
    node.alice_list(4, &revoking(everyone(), &revoked));
    let conflicting = node.alice.device_list(6, &revoking(everyone(), &rival));
    let alice = node.alice.account_id_bytes();
    let saturated = saturate(&node);
    reset_counts();

    let result = node.lists.publish(&conflicting);

    assert_busy(&result);
    assert_no_signature_checked();
    // Nothing was learned from the dropped list: the rival still holds its id.
    let rival_is_active = || {
        node.lists
            .active_device(&alice, rival.device_id())
            .unwrap()
            .is_some()
    };
    assert!(rival_is_active());
    drop(saturated);
    assert_eq!(
        node.lists.publish(&conflicting).unwrap(),
        PublishOutcome::Conflict
    );
    assert!(!rival_is_active());
}

#[test]
fn a_stale_device_list_with_a_new_tombstone_learns_nothing_when_the_gate_is_full() {
    let node = tiny_node();
    let (first, revoked) = (Device::new(1), Device::new(2));
    let everyone = || set_of(&[&first, &revoked]);
    node.alice_list(5, &everyone());
    let stale = node.alice.device_list(3, &revoking(everyone(), &revoked));
    let alice = node.alice.account_id_bytes();
    let saturated = saturate(&node);
    reset_counts();

    let result = node.lists.publish(&stale);

    assert_busy(&result);
    assert_no_signature_checked();
    let revoked_is_active = || {
        node.lists
            .active_device(&alice, revoked.device_id())
            .unwrap()
            .is_some()
    };
    assert!(revoked_is_active());
    drop(saturated);
    assert_eq!(
        node.lists.publish(&stale).unwrap(),
        PublishOutcome::Stale { current: 5 }
    );
    assert!(!revoked_is_active());
}

#[test]
fn a_stale_and_an_identical_bundle_take_a_permit_because_the_signature_precedes_the_floor() {
    let (node, device) = node_with_listed_device();
    let stored = node.publish_bundle(&device, 2);
    let stale = bundle_bytes(&node.alice, &device, 1);
    let saturated = saturate(&node);
    reset_counts();

    let identical_result = node.store.publish_bundle(&stored);
    let stale_result = node.store.publish_bundle(&stale);

    assert_busy(&identical_result);
    assert_busy(&stale_result);
    assert_no_signature_checked();
    drop(saturated);
    assert_eq!(
        node.store.publish_bundle(&stale).unwrap(),
        BundlePublishOutcome::Stale { current: 2 }
    );
}

#[test]
fn a_stale_and_an_identical_batch_take_a_permit_because_the_signature_precedes_the_floor() {
    let (node, device) = node_with_listed_device();
    node.publish_bundle(&device, 1);
    let stored = node.batch(&device, 2, fresh_keys(3));
    assert!(matches!(
        node.store.publish_prekeys(&stored).unwrap(),
        PrekeyPublishOutcome::Stored { stored: 3, .. }
    ));
    let stale = node.batch(&device, 1, fresh_keys(3));
    let saturated = saturate(&node);
    reset_counts();

    let identical_result = node.store.publish_prekeys(&stored);
    let stale_result = node.store.publish_prekeys(&stale);

    assert_busy(&identical_result);
    assert_busy(&stale_result);
    assert_no_signature_checked();
    drop(saturated);
    assert_eq!(
        node.store.publish_prekeys(&stale).unwrap(),
        PrekeyPublishOutcome::Stale { current: 2 }
    );
}

#[test]
fn a_cold_key_lookup_on_a_stale_profile_takes_a_permit_and_is_dropped_by_a_full_gate() {
    let node = tiny_node();
    let warm_profiles =
        SqliteProfileStore::open(&node.path, node.docs.clone(), node.gate.clone()).unwrap();
    assert_eq!(
        warm_profiles
            .publish(&node.alice.profile(2, "Newer"))
            .unwrap(),
        RecordPublishOutcome::Accepted { version: 2 }
    );
    // The node restarted: its key cache is empty, so the lookup verifies the
    // stored identity document, whatever the answer to the profile will be.
    let cold_docs = Arc::new(SqliteIdentityDocStore::open(&node.path, node.gate.clone()).unwrap());
    let cold_profiles = SqliteProfileStore::open(&node.path, cold_docs, node.gate.clone()).unwrap();
    let stale = node.alice.profile(1, "Older");
    let saturated = saturate(&node);
    reset_counts();

    let result = cold_profiles.publish(&stale);

    assert_busy(&result);
    assert_no_signature_checked();
    drop(saturated);
    assert_eq!(
        cold_profiles.publish(&stale).unwrap(),
        RecordPublishOutcome::Stale { current: 2 }
    );
}

#[test]
fn a_revocation_refused_at_a_full_queue_is_taken_on_retry() {
    let node = tiny_node();
    let (first, revoked) = (Device::new(1), Device::new(2));
    node.alice_list(1, &set_of(&[&first, &revoked]));
    let revocation = node
        .alice
        .device_list(2, &revoking(set_of(&[&first, &revoked]), &revoked));
    let alice = node.alice.account_id_bytes();
    let revoked_is_active = || {
        node.lists
            .active_device(&alice, revoked.device_id())
            .unwrap()
            .is_some()
    };
    let saturated = saturate(&node);

    let dropped = node.lists.publish(&revocation);

    assert_busy(&dropped);
    assert!(revoked_is_active());
    drop(saturated);
    assert_eq!(
        node.lists.publish(&revocation).unwrap(),
        PublishOutcome::Accepted { version: 2 }
    );
    assert!(!revoked_is_active());
}
