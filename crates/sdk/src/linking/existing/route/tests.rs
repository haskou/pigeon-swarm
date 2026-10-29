// SPDX-License-Identifier: AGPL-3.0-only
//! The inbox hook of rule A1: a blob that names the pending temporary identity
//! belongs to the linking handler whatever it then does, and never reaches the
//! normal inbox (review SL-PS024, I2 and I4). Real signed records, a real
//! profile and real libsignal sessions.

use pigeon_core::{envelope::Envelope, padding::PADDED_PLAINTEXT_BYTES};
use pigeon_crypto::secret_payload::SecretPayload;

use crate::linking::existing::tests::scene::{Scene, permanent_key};
use crate::{
    linking::{LinkingError, ReplyEvent},
    profile::{InboxError, InboxOutcome},
};

fn inbox_clock(scene: &Scene) -> std::sync::Arc<dyn pigeon_crypto::clock::Clock> {
    std::sync::Arc::clone(&scene.clock) as std::sync::Arc<dyn pigeon_crypto::clock::Clock>
}

#[tokio::test]
async fn a_blob_that_names_the_pending_identity_is_taken_by_the_linking_handler() {
    let mut scene = Scene::linking(Vec::new()).await;
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    assert_eq!(
        scene.device.route_inbox_blob(&blob),
        Ok(Some(ReplyEvent::Held))
    );
}

#[tokio::test]
async fn a_blob_that_names_the_pending_identity_and_is_dropped_is_still_the_linking_handlers() {
    let mut scene = Scene::linking(Vec::new()).await;
    let mut blob = scene.confirmed_blob(&permanent_key(), &[]);
    let last = blob.len() - 1;
    blob[last] ^= 0x01;
    assert_eq!(
        scene.device.route_inbox_blob(&blob),
        Ok(Some(ReplyEvent::Dropped)),
        "a blob that fails A2 is dropped by the handler, not handed on"
    );
    assert!(scene.device.pending().is_some());
}

#[tokio::test]
async fn a_blob_from_another_sender_is_left_to_the_normal_inbox() {
    let mut scene = Scene::linking(Vec::new()).await;
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    let mut other = Envelope::decode(&blob).expect("envelope");
    other.sender_identity = scene
        .existing
        .account
        .identity()
        .expect("identity")
        .public_key()
        .expect("key");
    assert_eq!(scene.device.route_inbox_blob(&other.encode()), Ok(None));
}

#[tokio::test]
async fn without_a_pending_linking_no_blob_is_the_linking_handlers() {
    let mut scene = Scene::linking(Vec::new()).await;
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    scene.device.cancel_pending();
    assert_eq!(scene.device.route_inbox_blob(&blob), Ok(None));
}

#[tokio::test]
async fn a_dropped_blob_does_not_reach_the_profile_inbox() {
    let mut scene = Scene::linking(Vec::new()).await;
    let mut blob = scene.confirmed_blob(&permanent_key(), &[]);
    let last = blob.len() - 1;
    blob[last] ^= 0x01;
    let mut inbox = scene.profile.inbox(inbox_clock(&scene));
    let outcome = inbox
        .open_or_link(&mut scene.device, &scene.existing.account, &blob)
        .expect("routed");
    assert!(
        matches!(outcome, InboxOutcome::Linking(ReplyEvent::Dropped)),
        "the handler's drop is the end of the blob"
    );
}

#[tokio::test]
async fn a_blob_for_nobody_pending_goes_to_the_profile_inbox_and_is_refused_there() {
    let mut scene = Scene::linking(Vec::new()).await;
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    scene.device.cancel_pending();
    let mut inbox = scene.profile.inbox(inbox_clock(&scene));
    let outcome = inbox.open_or_link(&mut scene.device, &scene.existing.account, &blob);
    assert!(
        matches!(outcome, Err(InboxError::Receive(_))),
        "with no linking pending the normal inbox sees the blob, and it does not open"
    );
}

#[tokio::test]
async fn a_reply_that_decrypts_but_does_not_parse_ends_the_linking_through_the_hook() {
    let mut scene = Scene::linking(Vec::new()).await;
    let size = PADDED_PLAINTEXT_BYTES[0];
    let mut payload = SecretPayload::with_capacity(size).expect("capacity");
    payload.extend_from_slice(&[1]).expect("version");
    payload
        .extend_from_slice(&1_u32.to_be_bytes())
        .expect("length");
    payload.extend_from_slice(&[0xFF]).expect("reply");
    payload.pad_with_zeros_to(size).expect("padded");
    let blob = scene.blob_of_payload(&payload);
    let mut inbox = scene.profile.inbox(inbox_clock(&scene));
    let outcome = inbox.open_or_link(&mut scene.device, &scene.existing.account, &blob);
    assert!(matches!(
        outcome,
        Err(InboxError::Linking(LinkingError::ReplyUnreadable(_)))
    ));
    assert!(scene.device.pending().is_none());
}
