// SPDX-License-Identifier: AGPL-3.0-only
//! A stop in the middle of the tail (ADR 0025 section 2.8.5): the
//! same call finishes it with the same signed bytes, never publishes a bundle
//! without its private keys, and never draws a second set.

use std::time::Duration;

use pigeon_platform::clock::ManualClock;
use pigeon_proto::directory::DirectoryRequest;

use super::{
    node::{Kind, Loss, Node},
    scene::{Connector, NODE_ADDRESS, Scene},
};
use crate::{
    error::{SdkError, TransportError},
    new_device_draft::{
        publish::{PublishKeysError, build::build},
        resume_new_device_keys,
    },
    profile::pending_publication::{PendingPublication, PublicationState},
};

/// The Unix time of the first refusal at another node in these tests (2026).
const REFUSED_AT: u64 = 1_790_000_000;

fn sent_bundle(node: &Node) -> Vec<DirectoryRequest> {
    node.requests(Kind::Bundle)
}

fn pending_of(scene: &Scene) -> PendingPublication {
    match scene.profile.publication_state().unwrap() {
        PublicationState::Interrupted(pending) => *pending,
        state @ (PublicationState::Fresh | PublicationState::Published) => {
            panic!("expected an interrupted publication, found {state:?}")
        }
    }
}

fn is_lost_request(
    outcome: &Result<crate::new_device_draft::PublishedKeys, PublishKeysError>,
) -> bool {
    matches!(
        outcome,
        Err(PublishKeysError::Sdk(SdkError::Transport(
            TransportError::TimedOut
        )))
    )
}

#[tokio::test]
async fn a_stop_before_the_bundle_leaves_keeps_the_keys_and_the_retry_sends_the_same_bytes() {
    let scene = Scene::listed(2).await;
    scene.node.lose_once(Kind::Bundle, Loss::BeforeTheNode);

    let first = scene.publish(4).await;

    assert!(is_lost_request(&first));
    let held = scene.profile.held_one_time_prekey_ids().unwrap();
    assert_eq!(
        held.len(),
        4,
        "the private prekeys were kept before the send"
    );
    let pending = pending_of(&scene);
    assert_eq!(sent_bundle(&scene.node).len(), 0);

    let retried = scene.publish(4).await.unwrap();

    assert!(retried.resumed);
    assert_eq!(scene.profile.held_one_time_prekey_ids().unwrap(), held);
    let (bundle, batch) = pending.into_messages();
    assert_eq!(
        scene.node.requests(Kind::Bundle),
        [DirectoryRequest::PublishBundle(Box::new(bundle))]
    );
    assert_eq!(
        scene.node.requests(Kind::Prekeys),
        [DirectoryRequest::PublishPrekeys(Box::new(batch))]
    );
    assert!(matches!(
        scene.profile.publication_state().unwrap(),
        PublicationState::Published
    ));
}

#[tokio::test]
async fn a_lost_answer_to_the_bundle_is_finished_by_sending_the_same_bundle_again() {
    let scene = Scene::listed(2).await;
    scene.node.lose_once(Kind::Bundle, Loss::TheAnswer);

    let first = scene.publish(2).await;
    assert!(is_lost_request(&first));
    let retried = scene.publish(2).await.unwrap();

    assert!(retried.resumed);
    let sent = scene.node.requests(Kind::Bundle);
    assert_eq!(sent.len(), 2, "the node saw the bundle twice");
    assert_eq!(
        sent[0], sent[1],
        "byte for byte the same: a node answers it as applied"
    );
}

#[tokio::test]
async fn a_stop_between_the_bundle_and_the_prekeys_is_finished_with_the_same_batch() {
    let scene = Scene::listed(2).await;
    scene.node.lose_once(Kind::Prekeys, Loss::BeforeTheNode);

    let first = scene.publish(3).await;
    assert!(is_lost_request(&first));
    let held = scene.profile.held_one_time_prekey_ids().unwrap();
    let retried = scene.publish(3).await.unwrap();

    assert!(retried.resumed);
    let bundles = scene.node.requests(Kind::Bundle);
    assert_eq!(bundles.len(), 2);
    assert_eq!(bundles[0], bundles[1]);
    let mut published = scene.node.published_prekey_ids();
    let mut kept = held;
    published.sort_unstable();
    kept.sort_unstable();
    assert_eq!(
        published, kept,
        "the batch sent is the one whose keys are kept"
    );
}

#[tokio::test]
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "`DirectoryRequest` is a request enum, not a state: only one request kind is read"
)]
async fn a_stop_after_the_batch_before_the_record_is_deleted_is_finished_by_sending_both_again() {
    // The record is deleted last. Where that delete fails, the profile still
    // reads as interrupted and the next call sends the same two messages.
    let scene = Scene::listed(2).await;
    scene.publish(2).await.unwrap();
    let first_bundle = scene.node.requests(Kind::Bundle);
    let first_batch = scene.node.requests(Kind::Prekeys);
    scene
        .profile
        .keep_pending_publication(&PendingPublication::new(
            b"the node of the tail".to_vec(),
            NODE_ADDRESS.to_owned(),
            match &first_bundle[0] {
                DirectoryRequest::PublishBundle(bundle) => (**bundle).clone(),
                _ => unreachable!("a bundle request"),
            },
            match &first_batch[0] {
                DirectoryRequest::PublishPrekeys(batch) => (**batch).clone(),
                _ => unreachable!("a batch request"),
            },
        ))
        .unwrap();

    let retried = scene.publish(2).await.unwrap();

    assert!(retried.resumed);
    let bundles = scene.node.requests(Kind::Bundle);
    assert_eq!(bundles.len(), 2);
    assert_eq!(bundles[0], bundles[1]);
}

#[tokio::test]
async fn a_record_without_the_private_keys_was_never_sent_and_is_replaced() {
    let scene = Scene::listed(2).await;
    // A stop after the record was written and before the keys were kept.
    let stale = build(
        &scene.facts(),
        &scene.profile,
        b"the node of the tail",
        NODE_ADDRESS,
        scene.profile.check_room_for_publication(2).unwrap(),
        1,
        &pigeon_platform::clock::SystemClock,
    )
    .unwrap();
    scene
        .profile
        .keep_pending_publication(&stale.pending)
        .unwrap();
    assert!(matches!(
        scene.profile.publication_state().unwrap(),
        PublicationState::Fresh
    ));

    let published = scene.publish(2).await.unwrap();

    assert!(!published.resumed);
    let (stale_bundle, _) = stale.pending.into_messages();
    assert_ne!(
        scene.node.requests(Kind::Bundle),
        [DirectoryRequest::PublishBundle(Box::new(stale_bundle))],
        "the stale bundle, whose keys nobody kept, was not sent"
    );
    assert_eq!(scene.profile.held_one_time_prekey_ids().unwrap().len(), 2);
}

#[tokio::test]
async fn a_publication_signed_for_another_node_is_refused_and_nothing_is_sent_to_the_other() {
    let scene = Scene::listed(2).await;
    scene.node.lose_once(Kind::Prekeys, Loss::BeforeTheNode);
    assert!(is_lost_request(&scene.publish(2).await));
    let other = Node::new(b"another node");
    let list = scene.list(2, false);
    {
        let mut client = crate::directory::DirectoryClient::new(other.clone());
        client
            .publish_record_proto(
                pigeon_proto::directory::RecordKind::DeviceList,
                list,
                crate::port::SendPermit::for_test(),
            )
            .await
            .unwrap();
    }
    other.clear();

    let outcome = scene.publish_to(&other, "the other address", 2).await;

    // The error hands the caller where to retry: the address the first call
    // connected to and the peer id the batch is signed for, and from when the
    // other node is served (24 hours after this first refusal, which is stored).
    let status = scene.profile.publication_status().unwrap();
    let first_refusal = status
        .first_refusal_at
        .expect("the first refusal is stored");
    match outcome {
        Err(PublishKeysError::PendingForAnotherNode {
            node_address,
            node_peer_id,
            may_move_after,
        }) => {
            assert_eq!(node_address, NODE_ADDRESS);
            assert_eq!(node_peer_id, b"the node of the tail");
            assert_eq!(may_move_after, first_refusal + 86_400);
        }
        other => panic!("expected PendingForAnotherNode, found {other:?}"),
    }
    assert_eq!(other.kinds(), [Kind::FetchListing]);
}

#[tokio::test]
async fn a_publication_for_another_node_moves_after_24_h_through_publish_through() {
    let scene = Scene::listed(2).await;
    scene.node.lose_once(Kind::Prekeys, Loss::BeforeTheNode);
    assert!(is_lost_request(&scene.publish(2).await));
    let (kept_bundle, kept_batch) = pending_of(&scene).into_messages();
    let other = scene.other_node_listing(2).await;
    let clock = ManualClock::at_unix_secs(REFUSED_AT);
    let refused = scene
        .publish_to_at(&other, "the other address", 2, &clock)
        .await;
    assert!(
        matches!(refused, Err(PublishKeysError::PendingForAnotherNode { .. })),
        "{refused:?}"
    );
    clock.advance(Duration::from_hours(24));
    other.clear();

    let published = scene
        .publish_to_at(&other, "the other address", 2, &clock)
        .await
        .unwrap();

    assert!(published.resumed);
    assert_eq!(published.one_time_prekeys_stored, 2);
    // The listing of the tail, the listing of the move, then the two messages.
    assert_eq!(
        other.kinds(),
        [
            Kind::FetchListing,
            Kind::FetchListing,
            Kind::Bundle,
            Kind::Prekeys
        ]
    );
    assert_eq!(
        sent_bundle(&other),
        [DirectoryRequest::PublishBundle(Box::new(kept_bundle))],
        "the kept bundle bytes"
    );
    let [DirectoryRequest::PublishPrekeys(batch)] = &other.requests(Kind::Prekeys)[..] else {
        panic!("one batch reached the other node");
    };
    assert_eq!(batch.sequence, kept_batch.sequence + 1);
    let kept_ids: Vec<u32> = kept_batch
        .one_time_prekeys
        .iter()
        .map(|key| key.id)
        .collect();
    assert!(
        batch
            .one_time_prekeys
            .iter()
            .all(|key| !kept_ids.contains(&key.id)),
        "a fresh batch"
    );
    let status = scene.profile.publication_status().unwrap();
    assert_eq!(status.pending_at, None);
    assert_eq!(status.retired_keys, 2, "the kept batch is retired");
    assert_eq!(
        status.next_wipe_at,
        Some(REFUSED_AT + 86_400 + 2_592_000),
        "30 days after the finish"
    );
}

#[tokio::test]
async fn the_record_on_disk_keeps_the_address_the_first_call_connected_to() {
    // A client that restarted knows nothing but the profile: the address the
    // error returns is read from the record, not from the process that wrote it.
    let scene = Scene::listed(2).await;
    scene.node.lose_once(Kind::Prekeys, Loss::BeforeTheNode);
    assert!(is_lost_request(&scene.publish(2).await));
    assert_eq!(pending_of(&scene).node_address(), NODE_ADDRESS);
}

#[tokio::test]
async fn a_device_revoked_during_a_stop_publishes_nothing_on_the_retry() {
    let scene = Scene::listed(2).await;
    scene.node.lose_once(Kind::Bundle, Loss::BeforeTheNode);
    assert!(is_lost_request(&scene.publish(2).await));
    scene.serve(scene.list(3, true)).await;
    scene.node.clear();

    let outcome = scene.publish(2).await;

    assert!(matches!(outcome, Err(PublishKeysError::DeviceNotListed)));
    assert_eq!(scene.node.kinds(), [Kind::FetchListing]);
}

#[tokio::test]
async fn after_a_restart_the_seed_finishes_the_publication_with_the_same_bytes() {
    let scene = Scene::listed(2).await;
    scene.node.lose_once(Kind::Prekeys, Loss::BeforeTheNode);
    assert!(is_lost_request(&scene.publish(3).await));
    let (bundle, batch) = pending_of(&scene).into_messages();
    scene.node.clear();

    let resumed = resume_new_device_keys(
        scene.seed(),
        &scene.profile,
        &Connector(scene.node.clone()),
        NODE_ADDRESS,
        3,
        &pigeon_platform::clock::SystemClock,
    )
    .await
    .unwrap();

    assert!(resumed.resumed);
    assert_eq!(
        scene.node.kinds(),
        [
            Kind::FetchListing,
            Kind::FetchListing,
            Kind::Bundle,
            Kind::Prekeys
        ],
        "the identity document, the listing, then the two messages"
    );
    assert_eq!(
        scene.node.requests(Kind::Bundle),
        [DirectoryRequest::PublishBundle(Box::new(bundle))]
    );
    assert_eq!(
        scene.node.requests(Kind::Prekeys),
        [DirectoryRequest::PublishPrekeys(Box::new(batch))]
    );
}

#[tokio::test]
async fn after_a_restart_a_device_revoked_meanwhile_publishes_nothing() {
    let scene = Scene::listed(2).await;
    scene.node.lose_once(Kind::Bundle, Loss::BeforeTheNode);
    assert!(is_lost_request(&scene.publish(3).await));
    scene.serve(scene.list(3, true)).await;
    scene.node.clear();

    let outcome = resume_new_device_keys(
        scene.seed(),
        &scene.profile,
        &Connector(scene.node.clone()),
        NODE_ADDRESS,
        3,
        &pigeon_platform::clock::SystemClock,
    )
    .await;

    assert!(matches!(outcome, Err(PublishKeysError::DeviceNotListed)));
    assert_eq!(scene.node.requests(Kind::Bundle).len(), 0);
}

#[tokio::test]
async fn a_seed_of_another_account_is_refused_against_the_profile_binding_and_nothing_is_sent() {
    let scene = Scene::listed(2).await;
    let other =
        crate::test_support::seed::from_provisioning(pigeon_crypto::mothers::provisioning_b())
            .unwrap();

    let outcome = resume_new_device_keys(
        &other,
        &scene.profile,
        &Connector(scene.node.clone()),
        NODE_ADDRESS,
        3,
        &pigeon_platform::clock::SystemClock,
    )
    .await;

    // The profile is bound to the account of its own seed: the foreign seed is
    // refused before a connection is made, so nothing is fetched or sent.
    assert!(matches!(
        outcome,
        Err(PublishKeysError::SeedNotTheProfileAccount)
    ));
    assert_eq!(scene.node.kinds(), Vec::<Kind>::new());
    assert!(matches!(
        scene.profile.publication_state().unwrap(),
        PublicationState::Fresh
    ));
    assert_eq!(
        scene.profile.held_one_time_prekey_ids().unwrap(),
        Vec::<u32>::new()
    );
}

#[tokio::test]
async fn a_node_that_serves_the_identity_document_of_another_account_is_refused_before_the_listing()
{
    // The seed is the profile's, but the node serves a document that does not
    // verify for the account of that seed.
    let scene = Scene::listed(2).await;
    let other = Node::new(b"a node with another document");
    super::scene::contact()
        .publish_identity_doc_to(&other)
        .await;
    other.clear();

    let outcome = resume_new_device_keys(
        scene.seed(),
        &scene.profile,
        &Connector(other.clone()),
        NODE_ADDRESS,
        3,
        &pigeon_platform::clock::SystemClock,
    )
    .await;

    assert!(matches!(
        outcome,
        Err(PublishKeysError::Sdk(SdkError::PeerRecord(_)))
    ));
    assert_eq!(other.kinds(), [Kind::FetchListing]);
}

#[tokio::test]
async fn a_node_that_serves_no_identity_document_is_reported_as_such() {
    let scene = Scene::listed(2).await;
    let empty = Node::new(b"an empty node");

    let outcome = resume_new_device_keys(
        scene.seed(),
        &scene.profile,
        &Connector(empty.clone()),
        NODE_ADDRESS,
        3,
        &pigeon_platform::clock::SystemClock,
    )
    .await;

    assert!(matches!(outcome, Err(PublishKeysError::IdentityNotServed)));
    assert_eq!(empty.kinds(), [Kind::FetchListing]);
}

#[tokio::test]
async fn after_a_restart_a_node_that_serves_an_older_listing_than_the_one_that_listed_the_device_is_refused()
 {
    // The device was listed at version 4. A node serves version 3, which still
    // lists the key (a retry that published v+1 while a later version listed
    // the device). Without the kept floor a restart accepted it.
    let scene = Scene::listed_at(3, 4).await;

    let outcome = resume_new_device_keys(
        scene.seed(),
        &scene.profile,
        &Connector(scene.node.clone()),
        NODE_ADDRESS,
        3,
        &pigeon_platform::clock::SystemClock,
    )
    .await;

    assert!(matches!(outcome, Err(PublishKeysError::ListingBehind)));
    assert_eq!(scene.node.requests(Kind::Bundle).len(), 0);
    assert_eq!(scene.node.requests(Kind::Prekeys).len(), 0);
    assert_eq!(
        scene.profile.held_one_time_prekey_ids().unwrap(),
        Vec::<u32>::new()
    );
}

#[tokio::test]
async fn after_a_restart_a_listing_exactly_as_new_as_the_one_that_listed_the_device_is_accepted() {
    let scene = Scene::listed_at(4, 4).await;

    let resumed = resume_new_device_keys(
        scene.seed(),
        &scene.profile,
        &Connector(scene.node.clone()),
        NODE_ADDRESS,
        3,
        &pigeon_platform::clock::SystemClock,
    )
    .await
    .unwrap();

    assert_eq!(resumed.device_list_version, 4);
}

#[tokio::test]
async fn a_profile_that_no_linking_activated_has_no_floor_and_resume_publishes_nothing() {
    let scene = Scene::listed(2).await;
    scene.profile.forget_listing_seen_at_activation();

    let outcome = resume_new_device_keys(
        scene.seed(),
        &scene.profile,
        &Connector(scene.node.clone()),
        NODE_ADDRESS,
        3,
        &pigeon_platform::clock::SystemClock,
    )
    .await;

    assert!(matches!(
        outcome,
        Err(PublishKeysError::NotTheLinkedProfile)
    ));
    assert_eq!(scene.node.kinds(), Vec::<Kind>::new());
}

#[tokio::test]
async fn a_damaged_floor_record_makes_resume_publish_nothing() {
    let scene = Scene::listed(2).await;
    scene.profile.plant_record(
        crate::profile::activation_records::LISTED_RECORD,
        &[1, 0, 0],
    );

    let outcome = resume_new_device_keys(
        scene.seed(),
        &scene.profile,
        &Connector(scene.node.clone()),
        NODE_ADDRESS,
        3,
        &pigeon_platform::clock::SystemClock,
    )
    .await;

    assert!(matches!(
        outcome,
        Err(PublishKeysError::Profile(
            crate::profile::ProfileError::StoredRecordMalformed(
                crate::profile::StoredRecord::ListingVersion
            )
        ))
    ));
    assert_eq!(scene.node.kinds(), Vec::<Kind>::new());
}
