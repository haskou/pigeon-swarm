// SPDX-License-Identifier: AGPL-3.0-only
//! The order of the checks for a prekey batch (ADR 0014 section 2.5, "Order for
//! a prekey batch"): account and writer, the one signature, the
//! sequence floor and the byte-identical retry, and only then the key forms.
//! `key_form_checks` is the counting seam: it counts the batches that reached
//! the expensive check of a key's curve point.

use pigeon_crypto::error::DirectoryError;
use pigeon_crypto::prekey_batch::VerifiedPrekeyBatch;
use pigeon_proto::directory::{PREKEY_BATCH_DOMAIN, PrekeyBatch};
use rusqlite::params;

use super::PrekeyPublishOutcome;
use super::batch::key_form_checks;
use crate::records::bundle::BundleStore as _;
use crate::records::bundle::test_support::{Device, Node, bad_key, fresh_keys, set_of};
use crate::records::device_floors;
use crate::records::device_list::DeviceListStore as _;
use crate::records::identity_doc::IdentityDocStore as _;
use crate::records::refusal::Refusal;

fn node_with_device() -> (Node, Device) {
    let node = Node::new();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    (node, device)
}

fn invalid(error: DirectoryError) -> PrekeyPublishOutcome {
    PrekeyPublishOutcome::Refused(Refusal::Invalid(error))
}

#[test]
fn a_stale_batch_with_a_bad_key_answers_stale_and_decompresses_no_key() {
    let (node, device) = node_with_device();
    node.fill_pool(&device, 5, 2);
    let before = key_form_checks::count();
    let below = node.batch_with_unchecked_keys(&device, 4, vec![bad_key()]);
    let equal_other_body = node.batch_with_unchecked_keys(&device, 5, vec![bad_key()]);
    for request in [below, equal_other_body] {
        assert_eq!(
            node.store.publish_prekeys(&request).unwrap(),
            PrekeyPublishOutcome::Stale { current: 5 }
        );
    }
    assert_eq!(key_form_checks::count(), before);
}

#[test]
fn an_identical_retry_with_a_bad_key_is_answered_as_applied_and_decompresses_no_key() {
    let (node, device) = node_with_device();
    let request = node.batch_with_unchecked_keys(&device, 7, vec![fresh_keys(1)[0], bad_key()]);
    // The node accepted this body once, before the rule that refuses the key
    // (state planted: no honest batch with a bad key is ever stored).
    let holder = node
        .lists
        .active_device(&node.alice.account_id_bytes(), device.device_id())
        .unwrap()
        .unwrap();
    let digest = *VerifiedPrekeyBatch::verify_signature_gated(
        &PrekeyBatch::decode(&request).unwrap(),
        &node.peer.to_bytes(),
        &holder,
        &mut node.gate.slot(),
    )
    .unwrap()
    .body_digest();
    node.raw()
        .execute(
            "INSERT INTO prekey_pools (account_id, device_id, writer_key, body_digest, rejected)
             VALUES (?1, 1, ?2, ?3, 0)",
            params![
                node.alice.account_id_bytes().as_slice(),
                device.public.serialize().as_slice(),
                digest.as_slice()
            ],
        )
        .unwrap();
    device_floors::raise_batch_sequence(
        &node.raw(),
        &node.alice.account_id_bytes(),
        &device.public.serialize(),
        7,
    )
    .unwrap();

    let before = key_form_checks::count();
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Identical {
            stored: 0,
            rejected: 0
        }
    );
    assert_eq!(key_form_checks::count(), before);
}

#[test]
fn a_fresh_batch_with_a_bad_key_is_invalid_after_one_key_form_check_and_stores_nothing() {
    let (node, device) = node_with_device();
    node.fill_pool(&device, 1, 2);
    let pool = node.pool_ids(1);
    let before = key_form_checks::count();
    let request = node.batch_with_unchecked_keys(&device, 2, vec![fresh_keys(1)[0], bad_key()]);
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        invalid(DirectoryError::InvalidKey)
    );
    assert_eq!(key_form_checks::count(), before + 1);
    // The whole batch is refused: no key, and the floor did not move.
    assert_eq!(node.pool_ids(1), pool);
    assert_eq!(
        node.store
            .publish_prekeys(&node.batch(&device, 2, fresh_keys(1)))
            .unwrap(),
        PrekeyPublishOutcome::Stored {
            stored: 3,
            rejected: 0
        }
    );
}

#[test]
fn a_wrong_device_wins_over_a_bad_key() {
    let (node, _listed) = node_with_device();
    let not_listed = Device::new(2);
    let before = key_form_checks::count();
    let request = node.batch_with_unchecked_keys(&not_listed, 1, vec![bad_key()]);
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Refused(Refusal::DeviceNotActive)
    );
    assert_eq!(key_form_checks::count(), before);
}

#[test]
fn an_unknown_account_wins_over_a_bad_key() {
    let (node, device) = node_with_device();
    let before = key_form_checks::count();
    let request = node.batch_with_unchecked_keys(&device, 1, vec![bad_key()]);
    assert!(
        node.docs
            .remove_account(&node.alice.account_id_bytes())
            .unwrap()
    );
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Refused(Refusal::UnknownAccount)
    );
    assert_eq!(key_form_checks::count(), before);
}

#[test]
fn a_bad_signature_wins_over_a_bad_key() {
    let (node, device) = node_with_device();
    let mut batch =
        PrekeyBatch::decode(&node.batch_with_unchecked_keys(&device, 1, vec![bad_key()])).unwrap();
    batch.signature[0] ^= 1;
    let before = key_form_checks::count();
    assert_eq!(
        node.store
            .publish_prekeys(&batch.encode().unwrap())
            .unwrap(),
        invalid(DirectoryError::InvalidSignature)
    );
    assert_eq!(key_form_checks::count(), before);
}

#[test]
fn a_batch_signed_for_another_node_is_refused_before_any_key_form_check() {
    let (node, device) = node_with_device();
    let other_node = libp2p::PeerId::random();
    let request = {
        let mut batch = PrekeyBatch {
            account_id: node.alice.account_id_bytes(),
            device_id: 1,
            sequence: 1,
            one_time_prekeys: vec![bad_key()],
            signature: [0; 64],
        };
        let fields = batch.signed_fields(&other_node.to_bytes()).unwrap();
        batch.signature = *device
            .key
            .sign_for_tests(PREKEY_BATCH_DOMAIN, &fields)
            .unwrap()
            .as_bytes();
        batch.encode().unwrap()
    };
    let before = key_form_checks::count();
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        invalid(DirectoryError::InvalidSignature)
    );
    assert_eq!(key_form_checks::count(), before);
}

#[test]
fn a_hundred_keys_without_the_device_key_cost_no_key_form_check() {
    let (node, _device) = node_with_device();
    let batch = PrekeyBatch {
        account_id: node.alice.account_id_bytes(),
        device_id: 1,
        sequence: 1,
        one_time_prekeys: vec![bad_key(); 100],
        signature: [7; 64],
    };
    let before = key_form_checks::count();
    assert_eq!(
        node.store
            .publish_prekeys(&batch.encode().unwrap())
            .unwrap(),
        invalid(DirectoryError::InvalidSignature)
    );
    assert_eq!(key_form_checks::count(), before);
}

#[test]
fn a_good_fresh_batch_reaches_the_key_form_check_once() {
    let (node, device) = node_with_device();
    let before = key_form_checks::count();
    node.fill_pool(&device, 1, 3);
    assert_eq!(key_form_checks::count(), before + 1);
}
