// SPDX-License-Identifier: AGPL-3.0-only
//! The reply of kind "refused" against a scripted node set that cannot be
//! reached: the order of the steps, the cut-offs, the single send and the wipe
//! that runs whatever the `Put` did (ADR 0025 section 2.8.4). That the two bytes
//! arrive and end the linking on the existing device runs against a real node
//! in `tests/it/linking_new_device.rs` of `pigeon-libp2p-client`.

use std::time::Duration;

use super::{
    super::{NEW_DEVICE_WAIT, NotSent, REPLY_DEADLINE, RefusalOutcome, WipeReason},
    LinkingError, LinkingState, Scene, addresses, scene,
    scripted::NoNodes,
};

fn put_failed(outcome: &RefusalOutcome) -> bool {
    matches!(
        outcome,
        RefusalOutcome::NotSent(NotSent::Failed(LinkingError::Transport(_)))
    )
}

#[tokio::test]
async fn numbers_differ_tries_one_put_and_wipes_even_though_it_failed() {
    let mut scene = Scene::accepted().await;
    let nodes = NoNodes::default();
    let outcome = scene
        .linking
        .numbers_differ(&nodes, &addresses())
        .await
        .expect("accepted");
    assert!(put_failed(&outcome), "the node set cannot be reached");
    assert_eq!(nodes.connections(), 1, "one Put, no retry");
    assert_eq!(nodes.own_connections(), 0, "nothing is registered or made");
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
    assert_eq!(scene.linking.carried_grant_count(), 0);
    assert!(scene.linking.accepted().is_none());
    assert_eq!(scene.node.closed(), 1, "withdrawn at the acceptance, once");
}

#[tokio::test]
async fn a_second_numbers_differ_is_refused_and_sends_nothing() {
    let mut scene = Scene::accepted().await;
    let nodes = NoNodes::default();
    scene
        .linking
        .numbers_differ(&nodes, &addresses())
        .await
        .expect("accepted");
    let second = scene.linking.numbers_differ(&nodes, &addresses()).await;
    assert_eq!(second, Err(LinkingError::NewDeviceOutOfOrder));
    assert_eq!(nodes.connections(), 1, "no second Put");
}

#[tokio::test]
async fn numbers_differ_works_after_the_user_confirmed_and_makes_no_key() {
    let mut scene = Scene::confirmed().await;
    let nodes = NoNodes::default();
    let outcome = scene
        .linking
        .numbers_differ(&nodes, &addresses())
        .await
        .expect("accepted");
    assert!(put_failed(&outcome));
    assert_eq!(nodes.own_connections(), 0);
    assert_eq!(scene.linking.state(), LinkingState::Over);
}

#[tokio::test]
async fn a_refusal_exactly_at_the_cutoff_is_still_put() {
    let mut scene = Scene::accepted().await;
    scene.monotonic.advance(REPLY_DEADLINE);
    let nodes = NoNodes::default();
    let outcome = scene
        .linking
        .numbers_differ(&nodes, &addresses())
        .await
        .expect("accepted");
    assert!(put_failed(&outcome));
    assert_eq!(nodes.connections(), 1, "10 min exactly is in time");
}

#[tokio::test]
async fn a_refusal_after_the_cutoff_sends_nothing_and_wipes() {
    let mut scene = Scene::accepted().await;
    scene
        .monotonic
        .advance(REPLY_DEADLINE + Duration::from_nanos(1));
    let nodes = NoNodes::default();
    let outcome = scene
        .linking
        .numbers_differ(&nodes, &addresses())
        .await
        .expect("accepted");
    assert_eq!(
        outcome,
        RefusalOutcome::NotSent(NotSent::CutOff(WipeReason::ReplyTooLate))
    );
    assert_eq!(nodes.connections(), 0, "nothing is sent after the cut-off");
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
}

#[tokio::test]
async fn a_refusal_after_the_hard_cap_sends_nothing_and_names_the_deadline() {
    let mut scene = Scene::accepted().await;
    scene.monotonic.advance(NEW_DEVICE_WAIT);
    let nodes = NoNodes::default();
    let outcome = scene
        .linking
        .numbers_differ(&nodes, &addresses())
        .await
        .expect("accepted");
    assert_eq!(
        outcome,
        RefusalOutcome::NotSent(NotSent::CutOff(WipeReason::Deadline))
    );
    assert_eq!(nodes.connections(), 0);
    assert!(!scene.linking.holds_secrets());
}

#[tokio::test]
async fn a_refusal_after_a_cancel_sends_nothing_and_wipes() {
    let mut scene = Scene::accepted().await;
    scene.linking.cancel_handle().cancel();
    let nodes = NoNodes::default();
    let outcome = scene
        .linking
        .numbers_differ(&nodes, &addresses())
        .await
        .expect("accepted");
    assert_eq!(
        outcome,
        RefusalOutcome::NotSent(NotSent::CutOff(WipeReason::Cancelled))
    );
    assert_eq!(nodes.connections(), 0);
    assert!(!scene.linking.holds_secrets());
}

#[tokio::test]
async fn numbers_differ_before_the_acceptance_is_refused_and_changes_nothing() {
    let mut scene = scene().await;
    let nodes = NoNodes::default();
    let outcome = scene.linking.numbers_differ(&nodes, &addresses()).await;
    assert_eq!(outcome, Err(LinkingError::NewDeviceOutOfOrder));
    assert_eq!(nodes.connections(), 0);
    assert_eq!(scene.linking.state(), LinkingState::Inviting);
    assert_eq!(scene.node.closed(), 0, "the invitation is still open");
}
