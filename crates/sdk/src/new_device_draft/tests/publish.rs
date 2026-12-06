// SPDX-License-Identifier: AGPL-3.0-only
//! The tail of the activation: the new device publishes its bundle and
//! one-time prekeys. A real profile (`SQLCipher`, production
//! Argon2id), real signed records, real libsignal sessions; the only double is
//! the directory connection, which keeps what it is given, records the requests
//! in order and can lose one. The node's own answers to a retry (`Identical`)
//! are proven against a real node in `crates/libp2p-client/tests/it/linking_new_device`.

mod exits;
mod node;
mod scene;
mod stops;

use std::sync::Arc;

use pigeon_platform::clock::SystemClock;
use pigeon_proto::directory::limits::MAX_ONE_TIME_PREKEYS_PER_PUBLISH;
use pigeon_store::error::{PrekeyError, StoreError};

use self::{
    node::Kind,
    scene::{Scene, sealed_for},
};
use crate::new_device_draft::publish::PublishKeysError;
use crate::{
    error::{SdkError, StoreCause},
    profile::pending_publication::PublicationState,
};

#[tokio::test]
async fn the_listing_is_fetched_before_the_bundle_and_the_prekeys_are_sent() {
    let scene = Scene::listed(2).await;

    let published = scene.publish(3).await.unwrap();

    assert_eq!(
        scene.node.kinds(),
        [Kind::FetchListing, Kind::Bundle, Kind::Prekeys]
    );
    assert!(!published.resumed);
    assert_eq!(published.device_list_version, 2);
    assert_eq!(published.one_time_prekeys_stored, 3);
}

#[tokio::test]
async fn the_private_prekeys_the_profile_kept_open_a_first_message_to_the_published_bundle() {
    let scene = Scene::listed(2).await;
    scene.publish(3).await.unwrap();

    let first = sealed_for(&scene, b"hello new device").await;
    let mut inbox = scene.profile.inbox(Arc::new(SystemClock));
    let opened = inbox.open(&scene.new_device_account(), &first).unwrap();

    assert_eq!(opened.as_slice(), b"hello new device");
}

#[tokio::test]
async fn every_one_time_prekey_that_was_published_is_held_privately() {
    let scene = Scene::listed(2).await;
    scene.publish(5).await.unwrap();

    let mut held = scene.profile.held_one_time_prekey_ids().unwrap();
    let mut published = scene.node.published_prekey_ids();
    held.sort_unstable();
    published.sort_unstable();

    assert_eq!(published.len(), 5);
    assert_eq!(held, published);
}

#[tokio::test]
async fn the_largest_batch_is_published_and_one_above_it_is_refused_before_anything_is_kept() {
    let scene = Scene::listed(2).await;
    let refused = scene.publish(MAX_ONE_TIME_PREKEYS_PER_PUBLISH + 1).await;
    assert!(matches!(
        refused,
        Err(PublishKeysError::Sdk(SdkError::Store(StoreCause(
            StoreError::Prekey(PrekeyError::HeldPrekeysOverCap)
        ))))
    ));
    assert!(matches!(
        scene.profile.publication_state().unwrap(),
        PublicationState::Fresh
    ));
    assert_eq!(scene.profile.held_one_time_prekey_ids().unwrap().len(), 0);
    assert_eq!(scene.node.kinds(), [Kind::FetchListing]);

    let published = scene
        .publish(MAX_ONE_TIME_PREKEYS_PER_PUBLISH)
        .await
        .unwrap();

    assert_eq!(
        published.one_time_prekeys_stored,
        u32::try_from(MAX_ONE_TIME_PREKEYS_PER_PUBLISH).unwrap()
    );
}

#[tokio::test]
async fn a_device_revoked_after_the_wait_publishes_nothing_and_keeps_nothing() {
    let scene = Scene::listed(2).await;
    scene.serve(scene.list(3, true)).await;
    scene.node.clear();

    let outcome = scene.publish(3).await;

    assert!(matches!(outcome, Err(PublishKeysError::DeviceNotListed)));
    assert_eq!(scene.node.kinds(), [Kind::FetchListing]);
    assert!(matches!(
        scene.profile.publication_state().unwrap(),
        PublicationState::Fresh
    ));
    assert_eq!(scene.profile.held_one_time_prekey_ids().unwrap().len(), 0);
    assert!(scene.profile.used_prekey_ids().unwrap().is_empty());
}

#[tokio::test]
async fn a_list_that_gives_the_id_to_another_key_publishes_nothing() {
    let scene = Scene::listed(2).await;
    scene.serve(scene.list_with_other_key_at_our_id(3)).await;
    scene.node.clear();

    let outcome = scene.publish(3).await;

    assert!(matches!(outcome, Err(PublishKeysError::DeviceNotListed)));
    assert_eq!(scene.node.kinds(), [Kind::FetchListing]);
}

#[tokio::test]
async fn a_node_without_the_list_publishes_nothing() {
    let scene = Scene::unlisted().await;

    let outcome = scene.publish(3).await;

    assert!(matches!(outcome, Err(PublishKeysError::ListingNotServed)));
    assert_eq!(scene.node.kinds(), [Kind::FetchListing]);
}

#[tokio::test]
async fn an_older_list_than_the_one_that_listed_the_device_publishes_nothing() {
    let scene = Scene::listed_at(2, 3).await;

    let outcome = scene.publish(3).await;

    assert!(matches!(outcome, Err(PublishKeysError::ListingBehind)));
    assert_eq!(scene.node.kinds(), [Kind::FetchListing]);
}

#[tokio::test]
async fn a_list_signed_by_another_account_publishes_nothing() {
    let scene = Scene::listed(2).await;
    scene.serve(scene.list_of_another_account(3)).await;
    scene.node.clear();

    let outcome = scene.publish(3).await;

    assert!(matches!(
        outcome,
        Err(PublishKeysError::Sdk(SdkError::PeerRecord(_)))
    ));
    assert_eq!(scene.node.kinds(), [Kind::FetchListing]);
}

#[tokio::test]
async fn a_profile_of_another_device_sends_nothing() {
    let mut scene = Scene::listed(2).await;
    scene.facts_name_another_key();

    let outcome = scene.publish(3).await;

    assert!(matches!(
        outcome,
        Err(PublishKeysError::NotTheLinkedProfile)
    ));
    assert_eq!(scene.node.kinds(), Vec::<Kind>::new());
}

#[tokio::test]
async fn facts_that_name_another_device_id_for_the_profile_send_and_keep_nothing() {
    let mut scene = Scene::listed(2).await;
    scene.facts_name_another_device_id();

    let outcome = scene.publish(3).await;

    assert!(matches!(
        outcome,
        Err(PublishKeysError::NotTheLinkedProfile)
    ));
    assert_eq!(scene.node.kinds(), Vec::<Kind>::new());
    assert!(matches!(
        scene.profile.publication_state().unwrap(),
        PublicationState::Fresh
    ));
    assert_eq!(scene.profile.held_one_time_prekey_ids().unwrap().len(), 0);
    assert!(scene.profile.used_prekey_ids().unwrap().is_empty());
}

#[tokio::test]
async fn a_second_publication_is_refused_after_the_node_took_the_first() {
    let scene = Scene::listed(2).await;
    scene.publish(3).await.unwrap();
    scene.node.clear();

    let outcome = scene.publish(3).await;

    assert!(matches!(outcome, Err(PublishKeysError::AlreadyPublished)));
    assert_eq!(scene.node.kinds(), [Kind::FetchListing]);
}

#[tokio::test]
async fn a_removed_device_publishes_no_bundle_and_no_prekeys() {
    use crate::{
        directory::DirectoryClient,
        new_device_draft::publish::{KeyFacts, publish_through},
        profile::own_observation::tests::{Scene as Removed, seed},
        scripted::ScriptedNode,
    };
    let removed = Removed::new();
    removed.remove_this_device();
    let (seed, account_id, keys) = (seed(), removed.account_id(), removed.keys());
    let facts = KeyFacts {
        seed: &seed,
        account_id: &account_id,
        keys: &keys,
        device_id: removed.own_id(),
        device_key: removed.own_key(),
        listed_version: 1,
    };
    let mut directory = DirectoryClient::new(ScriptedNode::answering(Vec::new()));

    let published = publish_through(
        &mut directory,
        "/node",
        &facts,
        &removed.profile,
        1,
        &SystemClock,
    )
    .await;

    assert!(matches!(
        published,
        Err(PublishKeysError::Sdk(SdkError::OwnDeviceRemoved))
    ));
    assert!(
        directory.into_node().requests.is_empty(),
        "nothing was sent"
    );
}

/// The signing step itself refuses, with no refusal of the publication before
/// it, and makes no private key. The same call before the removal signs.
#[test]
fn linked_device_publication_signs_nothing_for_a_removed_device() {
    use crate::{
        new_device_draft::publish::{KeyFacts, build::build},
        profile::own_observation::tests::{Scene as Removed, seed},
    };
    let scene = Removed::new();
    let (seed, account_id, keys) = (seed(), scene.account_id(), scene.keys());
    let facts = KeyFacts {
        seed: &seed,
        account_id: &account_id,
        keys: &keys,
        device_id: scene.own_id(),
        device_key: scene.own_key(),
        listed_version: 1,
    };
    let sign = || {
        build(
            &facts,
            &scene.profile,
            b"a node",
            "/node",
            scene.profile.check_room_for_publication(1).unwrap(),
            1,
            &SystemClock,
        )
    };
    assert!(sign().is_ok(), "a listed device signs");

    scene.remove_this_device();

    assert_eq!(sign().err(), Some(SdkError::OwnDeviceRemoved));
}
