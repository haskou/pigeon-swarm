// SPDX-License-Identifier: AGPL-3.0-only
//! What the retry does not retry (row W6 of spec section 3.2.1; ADR 0021 section
//! 2.3): a `QUOTA_EXCEEDED` on an insert (the node is full), every other answer
//! and every fault, a device removed while it waits, and a network the device
//! has no mailbox for. Each ends the call with an error, with no wait and no
//! status. The one case that is retried here: an insert that gets no answer.

use std::time::Duration;

use pigeon_proto::mailbox_v1::ErrorCode;

use super::scene::{Ended, OWN_NODE, RotationNode, Scene, quota_exceeded, timed_out};
use crate::registration::RotationRetryCause;
use crate::{
    error::{SdkError, TransportError},
    registration::RegisterKind,
};

#[tokio::test]
async fn a_quota_exceeded_on_an_insert_is_reported_and_not_retried_on_the_schedule() {
    let scene = Scene::new();
    let network = scene.inserting("net-a");
    let mut node = RotationNode::answering(vec![Err(quota_exceeded())]);

    let ended = scene
        .register_as(&mut node, &network, RegisterKind::Insert)
        .await;

    assert_eq!(
        ended,
        Ended::Failed(SdkError::Transport(quota_exceeded())),
        "the node is full: waiting does not mend it"
    );
    assert_eq!(node.sent(), 1);
    assert!(scene.pending().is_empty(), "no status, no wait");
    assert_eq!(scene.recorded_at(&network, OWN_NODE), None);
}

#[tokio::test]
async fn an_insert_that_gets_no_answer_is_sent_again_as_the_same_bytes() {
    let scene = Scene::new();
    let network = scene.inserting("net-a");
    let mut node = RotationNode::answering(vec![Err(timed_out())]);

    let first = scene
        .register_as(&mut node, &network, RegisterKind::Insert)
        .await;
    assert_eq!(
        first,
        Ended::Retrying,
        "no answer is no refusal of the node"
    );
    assert_eq!(
        scene.pending(),
        [(network.clone(), RotationRetryCause::NoAnswer, 1)]
    );
    scene.advance(Duration::from_secs(60));
    let second = scene
        .register_as(&mut node, &network, RegisterKind::Insert)
        .await;

    assert_eq!(second, Ended::Registered(1));
    let received = node.received();
    assert_eq!(received.len(), 2);
    assert_eq!(received[0].content, received[1].content, "signed once");
    assert_eq!(scene.recorded_at(&network, OWN_NODE), Some(1));
    assert!(scene.pending().is_empty(), "the acceptance ends the status");
}

#[tokio::test]
async fn an_answer_that_is_neither_quota_exceeded_nor_no_answer_is_reported_with_no_wait() {
    let faults = [
        TransportError::Rejected(ErrorCode::RegistrationClosed),
        TransportError::Rejected(ErrorCode::Invalid),
        TransportError::connect(std::io::Error::other("no route")),
        TransportError::UnexpectedResponse,
        TransportError::TimestampRefused { node_time_ms: 1 },
    ];
    let scene = Scene::new();
    for (index, fault) in faults.into_iter().enumerate() {
        let network = scene.replacing(&format!("net-{index}"));
        let mut node = RotationNode::answering(vec![Err(fault.clone())]);

        let ended = scene.register(&mut node, &network).await;

        assert_eq!(
            ended,
            Ended::Failed(SdkError::Transport(fault.clone())),
            "{fault}"
        );
        assert_eq!(node.sent(), 1, "{fault}: one send, no resend");
        assert!(scene.pending().is_empty(), "{fault}: no status");
    }
}

#[tokio::test]
async fn a_device_removed_while_the_retry_waits_sends_no_more() {
    use super::scene::RemovedAfterSends;

    let scene = Scene::new();
    let network = scene.replacing("net-a");
    let vault = RemovedAfterSends::new(scene.vault().clone(), 1);
    let mut node = RotationNode::answering(vec![Err(timed_out())]);

    let first = scene
        .register_on(&vault, &mut node, &network, RegisterKind::Replace)
        .await;
    assert_eq!(first, Ended::Retrying);
    scene.advance(Duration::from_secs(60));
    let second = scene
        .register_on(&vault, &mut node, &network, RegisterKind::Replace)
        .await;

    assert_eq!(
        second,
        Ended::Failed(SdkError::OwnDeviceRemoved),
        "the permit is asked for every send"
    );
    assert_eq!(node.sent(), 1, "a removed device sends nothing (D16)");
}

#[tokio::test]
async fn a_network_the_device_has_no_mailbox_for_sends_nothing() {
    let scene = Scene::new();
    let known = scene.replacing("net-a");
    let unknown = Scene::network("net-unknown");
    let mut node = RotationNode::answering(Vec::new());

    let ended = scene.register(&mut node, &unknown).await;

    assert!(
        matches!(ended, Ended::Failed(_)),
        "a mailbox the vault does not hold is refused: {ended:?}"
    );
    assert_eq!(node.sent(), 0, "nothing is sent for it");
    assert!(scene.pending().is_empty(), "no status for it");
    assert_eq!(
        scene.version(&known),
        2,
        "the mailbox of another network is left alone"
    );
}
