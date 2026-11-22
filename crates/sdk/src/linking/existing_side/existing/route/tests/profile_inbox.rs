// SPDX-License-Identifier: AGPL-3.0-only
//! Rule A1 on `ProfileInbox::open_or_link`: the order, linking state first and
//! normal handler second, is proven through the `ProfileNormalHandler` seam
//! (card PS-735; review SL-PS725, mutant M3). The handler is a double that only
//! counts the blobs it is given; the records, the profile and the libsignal
//! sessions around it are real.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use pigeon_core::account::Account;
use zeroize::Zeroizing;

use crate::{
    linking::{
        InboxOutcome, ReplyEvent,
        existing_side::existing::tests::scene::{Scene, permanent_key},
    },
    profile::{ProfileInbox, ReceiveError, devices::grants::receive::Received},
};

/// What a normal handler returns for a blob.
type Opened = Result<Received, ReceiveError>;

/// The count of the blobs that reached a handler, and the handler itself: it
/// opens everything it is given, as an unconfirmed message (only a list served
/// in an open confirms a sender).
fn counting_handler() -> (Arc<AtomicUsize>, impl FnMut(&Account, &[u8]) -> Opened) {
    let reached = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&reached);
    let handler = move |_account: &Account, _blob: &[u8]| {
        counter.fetch_add(1, Ordering::SeqCst);
        Ok(Received::Unconfirmed(Zeroizing::new(
            b"opened by the normal handler".to_vec(),
        )))
    };
    (reached, handler)
}

fn dropped_blob(scene: &mut Scene) -> Vec<u8> {
    let mut blob = scene.confirmed_blob(&permanent_key(), &[]);
    let last = blob.len() - 1;
    blob[last] ^= 0x01;
    blob
}

#[tokio::test]
async fn a_dropped_blob_that_names_the_pending_identity_never_reaches_the_normal_handler() {
    let mut scene = Scene::linking(Vec::new()).await;
    let linking = scene.share_device();
    let blob = dropped_blob(&mut scene);
    let (reached, mut handler) = counting_handler();

    let outcome =
        ProfileInbox::open_or_link_with(&linking, &mut handler, &scene.existing.account, &blob)
            .await
            .expect("routed");

    assert!(matches!(
        outcome,
        InboxOutcome::Linking(ReplyEvent::Dropped)
    ));
    assert_eq!(
        reached.load(Ordering::SeqCst),
        0,
        "the normal handler must not see a blob that names the pending identity"
    );
}

#[tokio::test]
async fn a_held_blob_that_names_the_pending_identity_never_reaches_the_normal_handler() {
    let mut scene = Scene::linking(Vec::new()).await;
    let linking = scene.share_device();
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    let (reached, mut handler) = counting_handler();

    let outcome =
        ProfileInbox::open_or_link_with(&linking, &mut handler, &scene.existing.account, &blob)
            .await
            .expect("routed");

    assert!(matches!(outcome, InboxOutcome::Linking(ReplyEvent::Held)));
    assert_eq!(reached.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn the_same_dropped_blob_with_no_linking_pending_reaches_the_normal_handler_once() {
    let mut scene = Scene::linking(Vec::new()).await;
    let linking = scene.share_device();
    let blob = dropped_blob(&mut scene);
    linking.lock().await.cancel_pending();
    let (reached, mut handler) = counting_handler();

    let outcome =
        ProfileInbox::open_or_link_with(&linking, &mut handler, &scene.existing.account, &blob)
            .await
            .expect("routed");

    assert!(matches!(outcome, InboxOutcome::UnconfirmedMessage(_)));
    assert_eq!(
        reached.load(Ordering::SeqCst),
        1,
        "control: without a pending linking the blob is the normal handler's"
    );
}

#[tokio::test]
async fn the_same_held_blob_with_no_linking_pending_reaches_the_normal_handler_once() {
    let mut scene = Scene::linking(Vec::new()).await;
    let linking = scene.share_device();
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    linking.lock().await.cancel_pending();
    let (reached, mut handler) = counting_handler();

    let outcome =
        ProfileInbox::open_or_link_with(&linking, &mut handler, &scene.existing.account, &blob)
            .await
            .expect("routed");

    assert!(matches!(outcome, InboxOutcome::UnconfirmedMessage(_)));
    assert_eq!(reached.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_control_message_of_the_normal_handler_is_a_control_outcome_with_no_content() {
    let mut scene = Scene::linking(Vec::new()).await;
    let linking = scene.share_device();
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    linking.lock().await.cancel_pending();
    let mut control = |_account: &Account, _blob: &[u8]| -> Opened { Ok(Received::Control) };

    let outcome =
        ProfileInbox::open_or_link_with(&linking, &mut control, &scene.existing.account, &blob)
            .await
            .expect("routed");

    assert!(matches!(outcome, InboxOutcome::Control));
}
