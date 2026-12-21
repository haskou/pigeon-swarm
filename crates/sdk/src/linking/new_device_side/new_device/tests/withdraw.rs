// SPDX-License-Identifier: AGPL-3.0-only
//! What a cancel reports about the withdraw of the invitation at the node
//! (ADR 0025 section 2.6.5, `CloseLinking`): the node's answer decides whether
//! the user is told the code is gone or that it may still work until it
//! expires.

use std::time::Duration;

use pigeon_crypto::clock::timeout;
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::mailbox_v1::ErrorCode;

use super::*;
use crate::error::TransportError;

fn node_unreachable() -> TransportError {
    TransportError::request(std::io::Error::other("injected close failure"))
}

#[tokio::test]
async fn a_cancel_the_node_confirmed_reports_the_invitation_withdrawn() {
    let mut scene = scene().await;
    assert_eq!(scene.linking.cancel().await, Withdrawal::Confirmed);
    assert_eq!(scene.node.closed(), 1);
    assert_eq!(scene.linking.state(), LinkingState::Over);
}

#[tokio::test]
async fn a_cancel_whose_withdraw_failed_reports_that_the_code_may_still_be_live() {
    let mut scene = scene().await;
    scene.node.fail_closes_with(vec![node_unreachable()]);
    assert_eq!(scene.linking.cancel().await, Withdrawal::Unconfirmed);
    assert_eq!(scene.node.closed(), 1, "the close was tried");
    assert_eq!(scene.linking.state(), LinkingState::Over, "wiped anyway");
    assert!(!scene.linking.holds_secrets());
}

#[tokio::test]
async fn a_node_that_no_longer_holds_the_invitation_counts_as_a_withdraw() {
    let mut scene = scene().await;
    scene
        .node
        .fail_closes_with(vec![TransportError::Rejected(ErrorCode::Denied)]);
    assert_eq!(scene.linking.cancel().await, Withdrawal::Confirmed);
}

#[tokio::test]
async fn a_cancel_seen_by_a_poll_reports_the_failed_withdraw_too() {
    let mut scene = scene().await;
    scene.node.fail_closes_with(vec![node_unreachable()]);
    scene.linking.cancel_handle().cancel();
    assert_eq!(
        scene.linking.poll().await,
        Ok(Watch::Cancelled(Withdrawal::Unconfirmed))
    );
    assert_eq!(scene.node.closed(), 1);
}

/// A poll that a timeout drops while the node does not answer.
async fn dropped_while_waiting(scene: &mut Scene) {
    let ended = timeout(&TokioTimer, Duration::from_millis(50), scene.linking.poll()).await;
    assert!(ended.is_err(), "the poll was dropped, not answered");
}

#[tokio::test]
async fn a_poll_dropped_during_the_read_leaves_the_invitation_to_withdraw() {
    let mut scene = scene().await;
    scene.node.hang_reads();
    dropped_while_waiting(&mut scene).await;
    assert_eq!(scene.linking.state(), LinkingState::Inviting);
    assert_eq!(scene.linking.cancel().await, Withdrawal::Confirmed);
    assert_eq!(
        scene.node.closed(),
        1,
        "the dropped poll's code is withdrawn"
    );
}

#[tokio::test]
async fn a_poll_dropped_during_the_confirm_leaves_the_invitation_to_withdraw() {
    let mut scene = scene().await;
    scene.node.puts.lock().expect("puts").push(vec![0xA5; 64]);
    scene.node.hang_confirms();
    dropped_while_waiting(&mut scene).await;
    assert_eq!(scene.linking.state(), LinkingState::Inviting);
    assert_eq!(scene.linking.cancel().await, Withdrawal::Confirmed);
    assert_eq!(scene.node.closed(), 1);
}

#[tokio::test]
async fn a_dropped_poll_and_a_withdraw_the_node_refuses_report_the_code_as_live() {
    let mut scene = scene().await;
    scene.node.hang_reads();
    scene.node.fail_closes_with(vec![node_unreachable()]);
    dropped_while_waiting(&mut scene).await;
    assert_eq!(scene.linking.cancel().await, Withdrawal::Unconfirmed);
}

#[tokio::test]
async fn a_restart_found_by_a_read_that_a_cancel_met_shows_no_new_code_and_withdraws_it() {
    let mut scene = scene().await;
    scene
        .node
        .fail_reads_with(vec![TransportError::Rejected(ErrorCode::Denied)]);
    let cancel = scene.linking.cancel_handle();
    scene.node.on_read(move || cancel.cancel());
    assert_eq!(
        scene.linking.poll().await,
        Ok(Watch::Cancelled(Withdrawal::Confirmed))
    );
    assert_eq!(
        scene.node.closed(),
        2,
        "the old invitation is closed by the restart, the restarted one by the cancel"
    );
    assert_eq!(scene.linking.state(), LinkingState::Over);
}

#[tokio::test]
async fn a_cancel_after_the_acceptance_has_no_invitation_to_withdraw() {
    let mut scene = Scene::accepted().await;
    assert_eq!(scene.node.closed(), 1, "withdrawn at the acceptance");
    assert_eq!(scene.linking.cancel().await, Withdrawal::NothingOpen);
    assert_eq!(scene.node.closed(), 1, "no second close");
}

#[tokio::test]
async fn a_second_cancel_has_nothing_left_to_withdraw() {
    let mut scene = scene().await;
    assert_eq!(scene.linking.cancel().await, Withdrawal::Confirmed);
    assert_eq!(scene.linking.cancel().await, Withdrawal::NothingOpen);
    assert_eq!(scene.node.closed(), 1);
}
