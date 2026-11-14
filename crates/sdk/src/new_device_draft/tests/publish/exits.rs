// SPDX-License-Identifier: AGPL-3.0-only
//! The way out of a `STALE` answer to the resend of the tail (card PS-962; ADR
//! 0014 section 2.6 rule (b); ADR 0025 section 2.8.5): the bundle is signed
//! again above the floor the node reports, with a new batch, inside the window
//! and once per message. A real profile and real signed records; the node is
//! the in-memory double, which answers `STALE` where a test says so, since it
//! keeps no floors. The same exit against the real node is in
//! `tests/it/linking_new_device/publication_exits.rs`.

use pigeon_net::directory::DirectoryRequest;
use pigeon_proto::directory::{DeviceBundle, PrekeyBatch};

use super::{
    node::{Kind, Loss},
    scene::{NODE_ADDRESS, Scene},
};
use crate::{
    new_device_draft::publish::PublishKeysError,
    profile::{NodeFaultCause, ProfileError, pending_publication::PublicationState},
};

/// The bytes of `publication.signed.v1` for these numbers: the format byte 1 and
/// the two numbers as `u64` in big-endian order, 17 bytes.
fn counter_record(bundle_version: u64, batch_sequence: u64) -> Vec<u8> {
    let mut record = vec![1];
    record.extend(bundle_version.to_be_bytes());
    record.extend(batch_sequence.to_be_bytes());
    record
}

fn bundle_in(request: &DirectoryRequest) -> DeviceBundle {
    let DirectoryRequest::PublishBundle(bundle) = request else {
        panic!("not a bundle: {request:?}");
    };
    (**bundle).clone()
}

fn batch_in(request: &DirectoryRequest) -> PrekeyBatch {
    let DirectoryRequest::PublishPrekeys(batch) = request else {
        panic!("not a batch: {request:?}");
    };
    (**batch).clone()
}

/// A publication that stopped after the bundle was sent and before its answer
/// came back, so that the next call resends the kept bytes.
async fn stopped_after_the_bundle(keys: usize) -> Scene {
    let scene = Scene::listed(2).await;
    scene.node.lose_once(Kind::Bundle, Loss::TheAnswer);
    assert!(scene.publish(keys).await.is_err());
    scene
}

#[tokio::test]
async fn a_stale_resend_is_signed_again_with_a_new_batch_and_the_tail_ends() {
    let scene = stopped_after_the_bundle(3).await;
    let kept_ids = scene.profile.held_one_time_prekey_ids().unwrap();
    scene.node.clear();
    scene.node.answer_stale_once(Kind::Bundle, Some(1));

    let published = scene.publish(3).await.unwrap();

    assert!(published.resumed);
    assert_eq!(
        scene.node.kinds(),
        [
            Kind::FetchListing,
            Kind::Bundle,
            Kind::FetchListing,
            Kind::Bundle,
            Kind::Prekeys
        ],
        "the listing of the call, the kept bundle, the listing of the re-sign, the bundle again, the batch"
    );
    let bundles = scene.node.requests(Kind::Bundle);
    assert_eq!(bundle_in(&bundles[1]).version, 2);
    let batch = batch_in(&scene.node.requests(Kind::Prekeys)[0]);
    assert_eq!(batch.sequence, 2);
    assert_eq!(batch.one_time_prekeys.len(), kept_ids.len());
    assert!(
        batch
            .one_time_prekeys
            .iter()
            .all(|key| !kept_ids.contains(&key.id)),
        "no one-time key of the kept batch is published again"
    );
    assert_eq!(
        scene.profile.stored_signed_floor_record().unwrap(),
        Some(counter_record(2, 2))
    );
    assert!(matches!(
        scene.profile.publication_state().unwrap(),
        PublicationState::Published
    ));
}

#[tokio::test]
async fn a_floor_beyond_the_window_is_a_node_fault_that_names_the_node_and_signs_nothing() {
    let scene = stopped_after_the_bundle(2).await;
    let record = scene.profile.stored_publication_record().unwrap();
    let counter = scene.profile.stored_signed_floor_record().unwrap();
    scene.node.clear();
    scene
        .node
        .answer_stale_once(Kind::Bundle, Some(1 + 1_024 + 1));

    let outcome = scene.publish(2).await;

    let Err(PublishKeysError::Profile(ProfileError::PublicationNodeFault {
        node_address,
        cause,
    })) = outcome
    else {
        panic!("a floor beyond the window is a node fault");
    };
    assert_eq!(node_address, NODE_ADDRESS);
    assert_eq!(cause, NodeFaultCause::BeyondWindow);
    assert_eq!(
        scene.node.requests(Kind::Bundle).len(),
        1,
        "only the kept bundle"
    );
    assert_eq!(scene.profile.stored_publication_record().unwrap(), record);
    assert_eq!(scene.profile.stored_signed_floor_record().unwrap(), counter);
}

#[tokio::test]
async fn a_floor_at_the_end_of_the_window_is_signed_above() {
    let scene = stopped_after_the_bundle(2).await;
    scene.node.clear();
    scene.node.answer_stale_once(Kind::Bundle, Some(1 + 1_024));

    scene.publish(2).await.unwrap();

    let bundles = scene.node.requests(Kind::Bundle);
    assert_eq!(bundle_in(&bundles[1]).version, 1_026);
}

#[tokio::test]
async fn a_second_stale_answer_is_a_node_fault_with_the_counter_raised_once() {
    let scene = stopped_after_the_bundle(2).await;
    scene.node.clear();
    scene.node.answer_stale_once(Kind::Bundle, Some(1));
    scene.node.answer_stale_once(Kind::Bundle, Some(2));

    let outcome = scene.publish(2).await;

    assert!(matches!(
        outcome,
        Err(PublishKeysError::Profile(
            ProfileError::PublicationNodeFault { .. }
        ))
    ));
    assert_eq!(scene.node.requests(Kind::Bundle).len(), 2);
    assert_eq!(scene.node.requests(Kind::Prekeys).len(), 0);
    assert_eq!(
        scene.profile.stored_signed_floor_record().unwrap(),
        Some(counter_record(2, 2))
    );
}

#[tokio::test]
async fn a_stale_answer_to_a_resent_batch_is_signed_again_and_the_bundle_is_kept() {
    let scene = Scene::listed(2).await;
    scene.node.lose_once(Kind::Prekeys, Loss::TheAnswer);
    assert!(scene.publish(2).await.is_err());
    scene.node.clear();
    scene.node.answer_stale_once(Kind::Prekeys, Some(1));

    scene.publish(2).await.unwrap();

    let bundles = scene.node.requests(Kind::Bundle);
    assert_eq!(bundles.len(), 1, "the bundle was not signed again");
    let batches = scene.node.requests(Kind::Prekeys);
    assert_eq!(
        batches.len(),
        2,
        "the kept batch, then the one signed again"
    );
    assert_eq!(batch_in(&batches[1]).sequence, 2);
    assert_eq!(
        scene.profile.stored_signed_floor_record().unwrap(),
        Some(counter_record(1, 2))
    );
}
