// SPDX-License-Identifier: AGPL-3.0-only
//! The reply of kind "refused" on the real wire (ADR 0025 section 2.8.4): the new
//! device says the account numbers differ, the two bytes reach the existing
//! device's mailbox on a real node as one `SignalMessage` on the provisioning
//! session, the real `ExistingDevice` ends the linking on it, and the new device
//! wipes. The cut-off is moved with the manual monotonic clock.

use pigeon_sdk::linking::{NotSent, PENDING_LINKING_TIMEOUT, RefusalOutcome};

use super::*;

/// Addresses whose reply node nobody listens on, so the `Put` fails.
fn unreachable_reply_node(scene: &Scene) -> NodeAddresses {
    NodeAddresses {
        reply_node: "/ip4/127.0.0.1/tcp/1".to_owned(),
        ..scene.world.nodes()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_refused_reply_reaches_the_existing_device_which_ends_the_linking() {
    let mut scene = Scene::accepted().await;
    let nodes = scene.world.nodes();
    let outcome = scene
        .linking
        .numbers_differ(&crate::support::connector(), &nodes)
        .await
        .expect("accepted");
    assert_eq!(outcome, RefusalOutcome::Sent);
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
    assert!(scene.linking.accepted().is_none());
    scene.wiped.assert_nothing_was_made();

    let blobs = scene.world.reply_mailbox().await;
    let [blob] = blobs.as_slice() else {
        panic!("one reply expected, got {}", blobs.len());
    };
    assert!(scene.existing_device.lock().await.pending().is_some());
    let event = scene
        .existing_device
        .lock()
        .await
        .handle_reply_blob(blob)
        .unwrap();
    assert!(matches!(event, ReplyEvent::Cancelled), "A5: cancelled");
    assert!(
        scene.existing_device.lock().await.pending().is_none(),
        "the state is wiped"
    );
    // The linking handler is gone: the same blob is no longer its blob.
    let again = scene
        .existing_device
        .lock()
        .await
        .handle_reply_blob(blob)
        .unwrap();
    assert!(matches!(again, ReplyEvent::Dropped));
    assert_eq!(scene.world.reply_mailbox().await.len(), 1, "sent once");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_numbers_differ_puts_nothing_more() {
    let mut scene = Scene::accepted().await;
    let nodes = scene.world.nodes();
    scene
        .linking
        .numbers_differ(&crate::support::connector(), &nodes)
        .await
        .expect("accepted");
    let second = scene
        .linking
        .numbers_differ(&crate::support::connector(), &nodes)
        .await;
    assert_eq!(second, Err(LinkingError::NewDeviceOutOfOrder));
    assert_eq!(scene.world.reply_mailbox().await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn after_the_cutoff_nothing_is_put_and_the_new_device_wipes() {
    let mut scene = Scene::accepted().await;
    scene
        .monotonic
        .advance(REPLY_DEADLINE + Duration::from_nanos(1));
    let nodes = scene.world.nodes();
    let outcome = scene
        .linking
        .numbers_differ(&crate::support::connector(), &nodes)
        .await
        .expect("accepted");
    assert_eq!(
        outcome,
        RefusalOutcome::NotSent(NotSent::CutOff(WipeReason::ReplyTooLate))
    );
    assert_eq!(scene.world.reply_mailbox().await.len(), 0);
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
}

/// A connector whose dial to the reply node succeeds and then takes the clock
/// past the reply cut-off, as a slow dial does (up to 30 s in the transport).
fn slow_dial(scene: &Scene) -> Recording {
    let monotonic = Arc::clone(&scene.monotonic);
    Recording::new().on_outbound(move || monotonic.advance(REPLY_DEADLINE + Duration::from_secs(1)))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dial_that_ends_after_the_cutoff_puts_nothing_and_the_new_device_wipes() {
    let mut scene = Scene::accepted().await;
    let slow = slow_dial(&scene);
    let nodes = scene.world.nodes();
    let outcome = scene
        .linking
        .numbers_differ(&slow, &nodes)
        .await
        .expect("accepted");
    assert_eq!(
        outcome,
        RefusalOutcome::NotSent(NotSent::CutOff(WipeReason::ReplyTooLate))
    );
    assert_eq!(scene.world.reply_mailbox().await.len(), 0);
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dial_that_ends_after_the_cutoff_puts_no_confirmed_reply_either() {
    let mut scene = Scene::confirmed().await;
    let slow = slow_dial(&scene);
    let nodes = scene.world.nodes();
    let outcome = scene
        .linking
        .send_reply(&slow, &scene.drafter, &nodes)
        .await;
    assert_eq!(outcome, Ok(ReplyOutcome::Wiped(WipeReason::ReplyTooLate)));
    assert_eq!(scene.world.reply_mailbox().await.len(), 0);
    scene.assert_wiped();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dial_that_ends_exactly_at_the_cutoff_still_puts_the_refusal() {
    let mut scene = Scene::accepted().await;
    let monotonic = Arc::clone(&scene.monotonic);
    let on_time = Recording::new().on_outbound(move || monotonic.advance(REPLY_DEADLINE));
    let nodes = scene.world.nodes();
    let outcome = scene
        .linking
        .numbers_differ(&on_time, &nodes)
        .await
        .expect("accepted");
    assert_eq!(outcome, RefusalOutcome::Sent);
    assert_eq!(scene.world.reply_mailbox().await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn dropping_the_linking_sends_nothing_and_the_existing_device_ends_at_its_own_timeout() {
    let scene = Scene::accepted().await;
    let Scene {
        world,
        linking,
        existing_device,
        existing_monotonic,
        ..
    } = scene;
    // The app restarts: the linking value is dropped and nothing is rebuilt.
    drop(linking);
    assert_eq!(world.reply_mailbox().await.len(), 0, "a drop sends nothing");
    assert!(
        existing_device.lock().await.pending().is_some(),
        "nothing told the existing device"
    );
    existing_monotonic.advance(PENDING_LINKING_TIMEOUT);
    assert!(
        existing_device.lock().await.pending().is_none(),
        "it ends the linking at LV10 on its own"
    );
    assert_eq!(world.reply_mailbox().await.len(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_put_the_node_cannot_take_still_wipes_and_is_not_repeated() {
    let mut scene = Scene::accepted().await;
    let broken = unreachable_reply_node(&scene);
    let outcome = scene
        .linking
        .numbers_differ(&crate::support::connector(), &broken)
        .await
        .expect("accepted");
    assert!(
        matches!(
            outcome,
            RefusalOutcome::NotSent(NotSent::Failed(LinkingError::Transport(_)))
        ),
        "the Put failed"
    );
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
    assert_eq!(scene.world.reply_mailbox().await.len(), 0);
    // No second try with a good node.
    let nodes = scene.world.nodes();
    let second = scene
        .linking
        .numbers_differ(&crate::support::connector(), &nodes)
        .await;
    assert_eq!(second, Err(LinkingError::NewDeviceOutOfOrder));
    assert_eq!(scene.world.reply_mailbox().await.len(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_confirmed_reply_that_was_sealed_and_lost_is_never_replaced_by_a_refusal() {
    let mut scene = Scene::confirmed().await;
    let broken = unreachable_reply_node(&scene);
    let first = scene
        .linking
        .send_reply(&crate::support::connector(), &scene.drafter, &broken)
        .await;
    assert!(matches!(first, Err(LinkingError::Transport(_))));
    assert_eq!(scene.linking.state(), LinkingState::Accepted);

    let nodes = scene.world.nodes();
    let outcome = scene
        .linking
        .numbers_differ(&crate::support::connector(), &nodes)
        .await
        .expect("accepted");
    assert!(
        matches!(
            outcome,
            RefusalOutcome::NotSent(NotSent::Failed(LinkingError::Provisioning(_)))
        ),
        "the session already sealed its one message"
    );
    assert_eq!(scene.world.reply_mailbox().await.len(), 0);
    scene.assert_wiped();
}
