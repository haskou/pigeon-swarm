// SPDX-License-Identifier: AGPL-3.0-only
//! The inbox hook of rule A1: a blob that names the pending temporary identity
//! belongs to the linking handler whatever it then does, and never reaches the
//! normal inbox. Real signed records, a real
//! profile and real libsignal sessions.

mod profile_inbox;
mod receiver;

use pigeon_core::{envelope::Envelope, padding};
use pigeon_crypto::secret_payload::SecretPayload;

use crate::linking::{
    existing_side::existing::tests::scene::{Scene, permanent_key},
    test_support::{Existing, reply_blob, seal_payload_bytes},
};
use crate::{
    linking::{InboxOutcome, LinkingError, ReplyError, ReplyEvent},
    profile::InboxError,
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
async fn a_reply_of_a_linking_is_taken_while_the_profile_refuses_strangers() {
    let mut scene = Scene::linking(Vec::new()).await;
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    scene.share_device();
    scene.profile.set_refuses_strangers(true).unwrap();
    let mut inbox = scene.profile.inbox(inbox_clock(&scene));

    let outcome = inbox.open_or_link(&scene.existing.handle, &blob).await;

    assert!(matches!(
        outcome,
        Ok(InboxOutcome::Linking(ReplyEvent::Held))
    ));
}

#[tokio::test]
async fn a_dropped_blob_does_not_reach_the_profile_inbox() {
    let mut scene = Scene::linking(Vec::new()).await;
    let mut blob = scene.confirmed_blob(&permanent_key(), &[]);
    let last = blob.len() - 1;
    blob[last] ^= 0x01;
    scene.share_device();
    let mut inbox = scene.profile.inbox(inbox_clock(&scene));
    let outcome = inbox
        .open_or_link(&scene.existing.handle, &blob)
        .await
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
    let linking = scene.share_device();
    linking.lock().await.cancel_pending();
    let mut inbox = scene.profile.inbox(inbox_clock(&scene));
    let outcome = inbox.open_or_link(&scene.existing.handle, &blob).await;
    assert!(
        matches!(outcome, Err(InboxError::Receive(_))),
        "with no linking pending the normal inbox sees the blob, and it does not open"
    );
}

#[tokio::test]
async fn a_reply_that_decrypts_but_does_not_parse_ends_the_linking_through_the_hook() {
    let mut scene = Scene::linking(Vec::new()).await;
    // A one-byte reply in a plain ratchet padding (padding version 2) written
    // by `padding::ratchet_header`: the padding is canonical, so the refusal is
    // the reply's.
    let reply = [0xFF_u8];
    let size = padding::ratchet_padded_size(reply.len()).expect("size");
    let mut payload = SecretPayload::with_capacity(size).expect("capacity");
    let header = padding::ratchet_header(reply.len()).expect("header");
    payload.extend_from_slice(&header).expect("header");
    payload.extend_from_slice(&reply).expect("reply");
    payload.pad_with_zeros_to(size).expect("padded");
    let blob = scene.blob_of_payload(&payload);
    let linking = scene.share_device();
    let mut inbox = scene.profile.inbox(inbox_clock(&scene));
    let outcome = inbox.open_or_link(&scene.existing.handle, &blob).await;
    assert!(
        matches!(
            outcome,
            Err(InboxError::Linking(LinkingError::ReplyUnreadable(
                ReplyError::Truncated
            )))
        ),
        "a one-byte reply is refused by the reply reader, not by the padding"
    );
    assert!(linking.lock().await.pending().is_none());
}

const OTHER_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();

/// The stranger case of a session start that names the pending identity: the
/// header names the temporary identity, but the message was sealed by another
/// account, so the profile inbox refuses it before it reads any record.
///
/// This test does not prove the order of `ProfileInbox::open_or_link`; the
/// counting double in `profile_inbox` does. The real argument for why no test
/// can hand the real profile inbox a blob that passes A2 is this: a blob that
/// names the pending identity and passes the handler's checks has to be sealed
/// with the temporary identity's private key, and only the new device (the
/// temporary-key holder) has that key. That device already holds the seed
/// (E9), so a blob it seals gives it nothing it lacks. A stranger can seal
/// only what this test builds, a session start the profile inbox refuses, and
/// that is the case covered here.
#[tokio::test]
async fn the_profile_inbox_itself_refuses_a_session_start_that_names_the_pending_identity() {
    let mut scene = Scene::linking(Vec::new()).await;
    let stranger = Existing::with_seed(OTHER_SEED, scene.clock.as_ref());
    let (start, _) = seal_payload_bytes(&stranger, &scene.new, &[1], &scene.clock);
    let ciphertext = Envelope::decode(&start).expect("envelope").ciphertext;
    let blob = reply_blob(&scene.new, ciphertext);
    scene.device.cancel_pending();
    let mut inbox = scene.profile.inbox(inbox_clock(&scene));

    let refused = inbox.open(&scene.existing.account, &blob);

    assert!(
        refused.is_err(),
        "no records of the temporary identity exist, so its session start cannot open"
    );
}
