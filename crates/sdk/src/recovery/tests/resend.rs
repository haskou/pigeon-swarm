// SPDX-License-Identifier: AGPL-3.0-only
//! The bundle step of a recovery over a directory double (card PS-738): what a
//! profile with a publication in progress does with it, in the states a stop
//! leaves. Seeds, keys, records, signatures and profiles are real; only the
//! transport is a double. The same states against a real node are in
//! `tests/it/recovery/resume_publication.rs`.

use pigeon_net::directory::{DirectoryRequest, DirectoryResponse};
use pigeon_store::error::StoreError;

use super::TestClock;
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    profile::{ProfileError, own_observation::tests::Scene, pending_publication::RECORD_NAME},
    recovery::{
        RecoveryError,
        publication::{KeysRequest, ToPublish, publish_device_keys, sign_publication, to_publish},
    },
    scripted::ScriptedNode,
};

const ADDRESS: &str = "/ip4/127.0.0.1/tcp/4001/p2p/a-scripted-node";

/// The answers of a node that takes the bundle and a batch of two keys.
fn taking_both() -> ScriptedNode {
    ScriptedNode::answering(vec![
        DirectoryResponse::PublishBundle { version: 1 },
        DirectoryResponse::PublishPrekeys {
            stored: 2,
            rejected: 0,
        },
    ])
}

fn request(account: &pigeon_core::account::Account) -> KeysRequest<'_> {
    KeysRequest {
        account,
        node_address: ADDRESS,
        one_time_prekeys: 2,
        clock: &TestClock,
    }
}

#[tokio::test]
async fn a_record_without_kept_keys_is_replaced_and_the_resume_signs_a_new_bundle() {
    let scene = Scene::new();
    let account = scene.profile.stored_account().unwrap();
    // A stop after the record was written and before the keys were kept: nothing
    // was sent, so the record is stale.
    let (stale, _unkept) = sign_publication(
        &DirectoryClient::new(taking_both()),
        &scene.profile,
        &request(&account),
    )
    .unwrap();
    scene.profile.keep_pending_publication(&stale).unwrap();
    assert!(matches!(
        to_publish(&scene.profile).unwrap(),
        ToPublish::Fresh
    ));
    let mut directory = DirectoryClient::new(taking_both());

    publish_device_keys(
        &mut directory,
        &scene.profile,
        ToPublish::Fresh,
        &request(&account),
    )
    .await
    .unwrap();

    let sent = directory.into_node().requests;
    let (stale_bundle, _) = stale.into_messages();
    assert_eq!(sent.len(), 2);
    assert_ne!(
        sent[0],
        DirectoryRequest::PublishBundle(Box::new(stale_bundle)),
        "the stale bundle, whose keys nobody kept, was not sent"
    );
    assert_eq!(scene.profile.held_one_time_prekey_ids().unwrap().len(), 2);
}

#[tokio::test]
async fn a_publication_whose_keys_do_not_load_sends_nothing() {
    let scene = Scene::new();
    let account = scene.profile.stored_account().unwrap();
    let (pending, _never_kept) = sign_publication(
        &DirectoryClient::new(taking_both()),
        &scene.profile,
        &request(&account),
    )
    .unwrap();
    // The state said "interrupted", but the held set is not there to load.
    let mut directory = DirectoryClient::new(taking_both());

    let outcome = publish_device_keys(
        &mut directory,
        &scene.profile,
        ToPublish::Again(Box::new(pending)),
        &request(&account),
    )
    .await;

    assert!(matches!(
        outcome,
        Err(RecoveryError::Sdk(SdkError::Store(
            StoreError::PrivatePrekeysChanged
        )))
    ));
    assert_eq!(directory.into_node().requests.len(), 0);
}

#[tokio::test]
async fn a_damaged_record_resends_nothing_and_stays_as_it_was() {
    for keys_are_kept in [false, true] {
        let scene = Scene::new();
        let account = scene.profile.stored_account().unwrap();
        let (pending, private) = sign_publication(
            &DirectoryClient::new(taking_both()),
            &scene.profile,
            &request(&account),
        )
        .unwrap();
        if keys_are_kept {
            scene
                .profile
                .keep_publication::<ProfileError>(&pending, &private)
                .unwrap();
        }
        scene.damage(RECORD_NAME, b"not a publication");

        for _ in 0..2 {
            let outcome = to_publish(&scene.profile);

            assert!(
                matches!(
                    outcome,
                    Err(RecoveryError::Profile(
                        ProfileError::PendingPublicationMalformed
                    ))
                ),
                "keys kept: {keys_are_kept}"
            );
        }
    }
}

#[tokio::test]
async fn a_removed_device_resends_nothing() {
    let scene = Scene::new();
    let account = scene.profile.stored_account().unwrap();
    let mut directory = DirectoryClient::new(taking_both());
    let (pending, private) =
        sign_publication(&directory, &scene.profile, &request(&account)).unwrap();
    scene
        .profile
        .keep_publication::<ProfileError>(&pending, &private)
        .unwrap();
    assert!(matches!(
        to_publish(&scene.profile).unwrap(),
        ToPublish::Again(_)
    ));
    scene.remove_this_device();

    let outcome = publish_device_keys(
        &mut directory,
        &scene.profile,
        to_publish(&scene.profile).unwrap(),
        &request(&account),
    )
    .await;

    assert!(matches!(
        outcome,
        Err(RecoveryError::Sdk(SdkError::OwnDeviceRemoved))
    ));
    assert!(
        directory.into_node().requests.is_empty(),
        "nothing was sent"
    );
}
