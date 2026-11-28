// SPDX-License-Identifier: AGPL-3.0-only
//! An answer that needs no signature check takes no permit, and a fetch never
//! does: with the gate full they are answered as ever, and no signature is
//! checked.

use pigeon_crypto::error::{DirectoryError, RecordError};
use pigeon_proto::directory::DeviceBundle;

use super::support::{
    LIMIT, QUEUE, Saturated, assert_no_signature_checked, cold_stores, gate_of, reset_counts,
    saturate, tiny_node,
};
use crate::records::bundle::test_support::{
    Device, Node, bundle_bytes, fresh_keys, prefix, set_of, store_doc_past_the_checks,
};
use crate::records::bundle::{BundleFetchOutcome, BundlePublishOutcome, BundleStore as _};
use crate::records::device_list::{DeviceListStore as _, PublishOutcome};
use crate::records::fixtures::{
    Directory, doc_claiming, doc_with_pq_key_of, new_key, open_admission, set_of as set_of_key,
};
use crate::records::identity_doc::{AdmissionRefusal, IdentityAdmission, IdentityDocStore as _};
use crate::records::prekeys::PrekeyPublishOutcome;
use crate::records::profile::{ProfileStore as _, SqliteProfileStore};
use crate::records::{RecordPublishOutcome, Refusal};

/// The network the open node of these tests serves.
const SERVED: &str = "public";

/// Not a record of any kind.
const GARBAGE: &[u8] = b"not a record";

/// A node whose profile store shares its `IdentityDoc` store (so the keys of
/// Alice are in memory), and Alice's device 1, listed.
fn node_with_profiles() -> (Node, SqliteProfileStore, Device) {
    let node = tiny_node();
    let profiles =
        SqliteProfileStore::open(&node.path, node.docs.clone(), node.gate.clone()).unwrap();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    (node, profiles, device)
}

#[test]
fn a_stale_and_an_identical_identity_doc_are_answered_by_a_full_gate_without_a_signature() {
    let node = tiny_node();
    let current = node.alice.doc(2, &[]);
    assert_eq!(
        node.docs.publish(&current).unwrap(),
        RecordPublishOutcome::Accepted { version: 2 }
    );
    let stale = node.alice.doc(1, &[]);
    let _saturated = saturate(&node);
    reset_counts();

    let stale_answer = node.docs.publish(&stale).unwrap();
    let identical_answer = node.docs.publish(&current).unwrap();

    assert_eq!(stale_answer, RecordPublishOutcome::Stale { current: 2 });
    assert_eq!(
        identical_answer,
        RecordPublishOutcome::Identical { version: 2 }
    );
    assert_no_signature_checked();
}

#[test]
fn a_stale_and_an_identical_profile_with_warm_keys_are_answered_by_a_full_gate_without_a_signature()
{
    let (node, profiles, _device) = node_with_profiles();
    let current = node.alice.profile(2, "Current");
    assert_eq!(
        profiles.publish(&current).unwrap(),
        RecordPublishOutcome::Accepted { version: 2 }
    );
    let stale = node.alice.profile(1, "Older");
    let _saturated = saturate(&node);
    reset_counts();

    let stale_answer = profiles.publish(&stale).unwrap();
    let identical_answer = profiles.publish(&current).unwrap();

    assert_eq!(stale_answer, RecordPublishOutcome::Stale { current: 2 });
    assert_eq!(
        identical_answer,
        RecordPublishOutcome::Identical { version: 2 }
    );
    assert_no_signature_checked();
}

#[test]
fn a_stale_device_list_without_a_new_tombstone_and_an_identical_one_are_answered_by_a_full_gate() {
    let node = tiny_node();
    let (first, second) = (Device::new(1), Device::new(2));
    let current = node.alice.device_list(2, &set_of(&[&first, &second]));
    assert_eq!(
        node.lists.publish(&current).unwrap(),
        PublishOutcome::Accepted { version: 2 }
    );
    let stale = node.alice.device_list(1, &set_of(&[&first]));
    let _saturated = saturate(&node);
    reset_counts();

    let stale_answer = node.lists.publish(&stale).unwrap();
    let identical_answer = node.lists.publish(&current).unwrap();

    assert_eq!(stale_answer, PublishOutcome::Stale { current: 2 });
    assert_eq!(identical_answer, PublishOutcome::Identical { version: 2 });
    assert_no_signature_checked();
}

#[test]
fn an_undecodable_record_of_each_kind_is_answered_by_a_full_gate_without_a_signature() {
    let (node, profiles, _device) = node_with_profiles();
    let _saturated = saturate(&node);
    reset_counts();

    let doc = node.docs.publish(GARBAGE).unwrap();
    let profile = profiles.publish(GARBAGE).unwrap();
    let list = node.lists.publish(GARBAGE).unwrap();
    let bundle = node.store.publish_bundle(GARBAGE).unwrap();
    let batch = node.store.publish_prekeys(GARBAGE).unwrap();

    assert!(matches!(doc, RecordPublishOutcome::Invalid(_)));
    assert!(matches!(profile, RecordPublishOutcome::Invalid(_)));
    assert!(matches!(list, PublishOutcome::Invalid(_)));
    assert!(matches!(bundle, BundlePublishOutcome::Refused(_)));
    assert!(matches!(batch, PrekeyPublishOutcome::Refused(_)));
    assert_no_signature_checked();
}

/// The stored row pins another ML-DSA key than the received document carries.
/// No publication can store such a row (`AccountId` v2 hashes both keys, spec
/// section 3.13.7), so it is written past the checks; the pin compare stays as
/// defence in depth and still needs no signature.
#[test]
fn an_identity_doc_with_another_pinned_post_quantum_key_is_refused_without_verifying_the_stored_one()
 {
    let node = tiny_node();
    store_doc_past_the_checks(
        &node.docs,
        &node.alice.account_id_bytes(),
        &doc_with_pq_key_of(&node.alice, &node.bob, 1),
    );
    let current = node.alice.doc(2, &[]);
    let _saturated = saturate(&node);
    reset_counts();

    let outcome = node.docs.publish(&current).unwrap();

    assert!(matches!(
        outcome,
        RecordPublishOutcome::Invalid(RecordError::PinnedKeyChanged)
    ));
    assert_no_signature_checked();
}

#[test]
fn an_identity_doc_that_claims_another_account_is_refused_wrong_account_by_a_full_gate() {
    let node = tiny_node();
    // Bob's key and signatures under Alice's account id, above her floor: the
    // account its own key hashes to is not the one it names.
    let claiming = doc_claiming(&node.bob.doc(2, &[]), node.alice.keys().account_id());
    let _saturated = saturate(&node);
    reset_counts();

    let outcome = node.docs.publish(&claiming).unwrap();

    assert!(matches!(
        outcome,
        RecordPublishOutcome::Invalid(RecordError::WrongAccount)
    ));
    assert_no_signature_checked();
}

#[test]
fn a_first_identity_doc_on_a_closed_node_is_refused_by_a_full_gate_without_a_signature() {
    let gate = gate_of(LIMIT, QUEUE);
    let node = Directory::with_gate(IdentityAdmission::Closed, gate);
    let first = node.alice.doc(1, &[SERVED]);
    let _saturated = Saturated::of(
        &node.gate,
        LIMIT,
        QUEUE,
        node.alice.keys(),
        &node.alice.profile(1, "holder"),
    );
    reset_counts();

    let outcome = node.docs.publish_from_client(&first).unwrap();

    assert_eq!(
        outcome,
        RecordPublishOutcome::Refused(AdmissionRefusal::RegistrationClosed)
    );
    assert_no_signature_checked();
}

#[test]
fn a_first_identity_doc_over_the_quota_is_refused_by_a_full_gate_without_a_signature() {
    let gate = gate_of(LIMIT, QUEUE);
    let node = Directory::with_gate(open_admission(1, &[SERVED]), gate);
    assert_eq!(
        node.docs
            .publish_from_client(&node.alice.doc(1, &[SERVED]))
            .unwrap(),
        RecordPublishOutcome::Accepted { version: 1 }
    );
    let bobs_first = node.bob.doc(1, &[SERVED]);
    let _saturated = Saturated::of(
        &node.gate,
        LIMIT,
        QUEUE,
        node.alice.keys(),
        &node.alice.profile(1, "holder"),
    );
    reset_counts();

    let outcome = node.docs.publish_from_client(&bobs_first).unwrap();

    assert_eq!(
        outcome,
        RecordPublishOutcome::Refused(AdmissionRefusal::QuotaExceeded)
    );
    assert_no_signature_checked();
}

#[test]
fn a_record_of_an_unknown_account_is_refused_by_a_full_gate_without_a_signature() {
    let gate = gate_of(LIMIT, QUEUE);
    let node = Directory::with_gate(IdentityAdmission::Closed, gate);
    let profile = node.alice.profile(1, "Nobody");
    let list = node.alice.device_list(1, &set_of_key(&new_key()));
    let _saturated = Saturated::of(
        &node.gate,
        LIMIT,
        QUEUE,
        node.alice.keys(),
        &node.alice.profile(1, "holder"),
    );
    reset_counts();

    let profile_answer = node.profiles.publish(&profile).unwrap();
    let list_answer = node.lists.publish(&list).unwrap();

    assert_eq!(profile_answer, RecordPublishOutcome::UnknownAccount);
    assert_eq!(list_answer, PublishOutcome::UnknownAccount);
    assert_no_signature_checked();
}

#[test]
fn a_bundle_with_a_key_that_is_not_canonical_is_refused_by_a_full_gate_without_a_signature() {
    let (node, _profiles, device) = node_with_profiles();
    let mut bundle = DeviceBundle::decode(&bundle_bytes(&node.alice, &device, 1)).unwrap();
    // The form of the key is checked before the signature, so the damaged
    // bundle is refused for its form and never reaches the gate.
    bundle.device_auth_public_key[32] |= 0x80;
    let damaged = bundle.encode().unwrap();
    let _saturated = saturate(&node);
    reset_counts();

    let outcome = node.store.publish_bundle(&damaged).unwrap();

    assert_eq!(
        outcome,
        BundlePublishOutcome::Refused(Refusal::Invalid(DirectoryError::InvalidKey))
    );
    assert_no_signature_checked();
}

#[test]
fn a_bundle_and_a_batch_of_a_device_that_is_not_active_are_refused_by_a_full_gate() {
    let (node, _profiles, _listed) = node_with_profiles();
    let stranger = Device::new(2);
    let bundle = bundle_bytes(&node.alice, &stranger, 1);
    let batch = node.batch(&stranger, 1, fresh_keys(2));
    let _saturated = saturate(&node);
    reset_counts();

    let bundle_answer = node.store.publish_bundle(&bundle).unwrap();
    let batch_answer = node.store.publish_prekeys(&batch).unwrap();

    assert_eq!(
        bundle_answer,
        BundlePublishOutcome::Refused(Refusal::DeviceNotActive)
    );
    assert_eq!(
        batch_answer,
        PrekeyPublishOutcome::Refused(Refusal::DeviceNotActive)
    );
    assert_no_signature_checked();
}

#[test]
fn a_fetch_of_each_kind_is_served_with_the_gate_full() {
    let (node, profiles, device) = node_with_profiles();
    let profile = node.alice.profile(1, "Alice");
    assert_eq!(
        profiles.publish(&profile).unwrap(),
        RecordPublishOutcome::Accepted { version: 1 }
    );
    let bundle = node.publish_bundle(&device, 1);
    node.fill_pool(&device, 1, 3);
    let alice = node.alice.account_id_bytes();
    let _saturated = saturate(&node);
    reset_counts();

    let doc = node.docs.fetch(&alice).unwrap();
    let fetched_profile = profiles.fetch(&alice).unwrap();
    let list = node.lists.fetch(&alice).unwrap();
    let served = node.fetch(1, Some(prefix(1)), 0);

    assert!(doc.is_some());
    assert_eq!(fetched_profile, Some(profile));
    assert!(list.is_some());
    match served {
        BundleFetchOutcome::Served {
            bundle: served_bundle,
            one_time_prekey,
        } => {
            assert_eq!(served_bundle, bundle);
            assert!(one_time_prekey.is_some());
        }
        BundleFetchOutcome::NotFound => panic!("the bundle is served"),
    }
    assert_no_signature_checked();
}

#[test]
fn a_bundle_fetch_with_a_cold_key_cache_verifies_nothing_and_hands_out_a_prekey() {
    let (node, _profiles, device) = node_with_profiles();
    node.publish_bundle(&device, 1);
    node.fill_pool(&device, 1, 3);
    let cold = cold_stores(&node);
    let _saturated = saturate(&node);
    reset_counts();

    let served = cold
        .bundles
        .fetch_bundle(
            &node.alice.account_id_bytes(),
            device.device_id(),
            Some(prefix(1)),
            node.at(0),
        )
        .unwrap();

    assert!(matches!(
        served,
        BundleFetchOutcome::Served {
            one_time_prekey: Some(_),
            ..
        }
    ));
    assert_no_signature_checked();
}

#[test]
fn a_join_and_a_custodian_lookup_with_a_cold_key_cache_verify_nothing() {
    let (node, _profiles, device) = node_with_profiles();
    node.publish_bundle(&device, 1);
    node.fill_pool(&device, 1, 3);
    let cold = cold_stores(&node);
    let alice = node.alice.account_id_bytes();
    let _saturated = saturate(&node);
    reset_counts();

    let join = cold.lists.join(&alice).unwrap();
    let active = cold
        .lists
        .active_device(&alice, device.device_id())
        .unwrap();
    let custodian = cold
        .bundles
        .custodian_key(&alice, device.device_id())
        .unwrap();

    assert!(join.is_some());
    assert!(active.is_some());
    assert_eq!(custodian, Some(device.public));
    assert_no_signature_checked();
}

#[test]
fn a_removed_account_has_no_join_with_a_cold_key_cache() {
    let (node, _profiles, _device) = node_with_profiles();
    let alice = node.alice.account_id_bytes();
    assert!(node.docs.remove_account(&alice).unwrap());
    let cold = cold_stores(&node);
    let _saturated = saturate(&node);
    reset_counts();

    let join = cold.lists.join(&alice).unwrap();

    assert!(join.is_none());
    assert_eq!(cold.docs.fetch(&alice).unwrap(), None);
    assert_no_signature_checked();
}
