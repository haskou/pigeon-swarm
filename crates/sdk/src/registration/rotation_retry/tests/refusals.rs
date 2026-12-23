// SPDX-License-Identifier: AGPL-3.0-only
//! What each failure of a `Register` does to the retry (ADR 0021 section 2.3.1;
//! ADR 0025 row W6). A replace waits after every one of them and keeps its
//! signed bytes; a `DENIED` alone makes a further version. An insert waits only
//! after no answer: every other answer ends the call with an error, with no
//! wait and no status. So do a device removed while it waits and a network the
//! device has no mailbox for, whatever the kind.

use std::time::Duration;

use pigeon_proto::mailbox_v1::ErrorCode;

use super::scene::{
    Ended, ForgetfulVault, OWN_NODE, RotationNode, Scene, quota_exceeded, timed_out,
};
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

/// The failures of a send that are neither `QUOTA_EXCEEDED`, `DENIED` nor no
/// answer, each with the cause a replace that waits after it shows.
fn faults() -> [(TransportError, RotationRetryCause); 6] {
    [
        (
            TransportError::Rejected(ErrorCode::RegistrationClosed),
            RotationRetryCause::Refused,
        ),
        (
            TransportError::Rejected(ErrorCode::Invalid),
            RotationRetryCause::Refused,
        ),
        (
            TransportError::Rejected(ErrorCode::Internal),
            RotationRetryCause::NoAnswer,
        ),
        (
            TransportError::connect(std::io::Error::other("no route")),
            RotationRetryCause::NoAnswer,
        ),
        (
            TransportError::UnexpectedResponse,
            RotationRetryCause::NoAnswer,
        ),
        (
            TransportError::TimestampRefused { node_time_ms: 1 },
            RotationRetryCause::NoAnswer,
        ),
    ]
}

/// The node may have stored the record before it failed, so a second signature
/// could be other bytes, a `DENIED` and a key for nothing.
#[tokio::test]
async fn a_replace_that_fails_in_any_way_but_denied_waits_and_keeps_its_bytes() {
    let scene = Scene::new();
    for (index, (fault, cause)) in faults().into_iter().enumerate() {
        let network = scene.replacing(&format!("net-{index}"));
        let mut node = RotationNode::answering(vec![Err(fault.clone())]);

        let first = scene.register(&mut node, &network).await;

        assert_eq!(first, Ended::Retrying, "{fault}");
        assert_eq!(scene.pending(), [(network.clone(), cause, 1)], "{fault}");
        assert_eq!(scene.register(&mut node, &network).await, Ended::Waiting);
        scene.advance(Duration::from_secs(60));
        assert_eq!(
            scene.register(&mut node, &network).await,
            Ended::Registered(2),
            "{fault}: no further version"
        );
        let received = node.received();
        assert_eq!(received.len(), 2, "{fault}");
        assert_eq!(received[0].content, received[1].content, "{fault}");
        assert!(scene.pending().is_empty(), "{fault}");
    }
}

/// Two `DENIED` in one call end it; the version made after the first one is
/// stored, and the next call sends it as the bytes signed for it.
#[tokio::test]
async fn a_replace_that_is_denied_twice_waits_and_sends_the_stored_version_next() {
    let scene = Scene::new();
    let network = scene.replacing("net-a");
    let denied = || Err(TransportError::Rejected(ErrorCode::Denied));
    let mut node = RotationNode::answering(vec![denied(), denied()]);

    let first = scene.register(&mut node, &network).await;

    assert_eq!(first, Ended::Retrying);
    assert_eq!(
        scene.pending(),
        [(network.clone(), RotationRetryCause::Refused, 1)]
    );
    assert_eq!(node.versions(), [2, 3], "one further version");
    scene.advance(Duration::from_secs(60));
    assert_eq!(
        scene.register(&mut node, &network).await,
        Ended::Registered(3)
    );
    let received = node.received();
    assert_eq!(received[1].content, received[2].content);
}

/// The node took the version and this device could not write that down: the
/// call reports the error of the store, and the next one sends the same bytes,
/// which the node takes as a repeat.
#[tokio::test]
async fn a_store_that_fails_after_the_node_accepted_waits_and_keeps_the_signed_bytes() {
    let scene = Scene::new();
    let network = scene.replacing("net-a");
    let vault = ForgetfulVault::new(scene.vault().clone());
    let mut node = RotationNode::answering(Vec::new());

    let first = scene
        .register_on(&vault, &mut node, &network, RegisterKind::Replace)
        .await;

    assert!(
        matches!(first, Ended::Failed(SdkError::Store(_))),
        "{first:?}"
    );
    assert_eq!(
        scene.pending(),
        [(network.clone(), RotationRetryCause::LocalFailure, 1)]
    );
    assert_eq!(
        scene.register(&mut node, &network).await,
        Ended::Waiting,
        "no send on every tick"
    );
    scene.advance(Duration::from_secs(60));
    assert_eq!(
        scene.register(&mut node, &network).await,
        Ended::Registered(2)
    );
    let received = node.received();
    assert_eq!(received.len(), 2);
    assert_eq!(received[0].content, received[1].content);
}

/// Another handle of the profile moved the mailbox on while this call was
/// refused: the next call reads the mailbox again.
#[tokio::test]
async fn a_mailbox_that_changed_under_a_denied_call_waits() {
    let scene = Scene::new();
    let network = scene.replacing("net-a");
    let vault = ForgetfulVault::changed_meanwhile(scene.vault().clone());
    let denied = Err(TransportError::Rejected(ErrorCode::Denied));
    let mut node = RotationNode::answering(vec![denied]);

    let ended = scene
        .register_on(&vault, &mut node, &network, RegisterKind::Replace)
        .await;

    assert_eq!(ended, Ended::Retrying);
    assert_eq!(
        scene.pending(),
        [(network.clone(), RotationRetryCause::Refused, 1)]
    );
}

#[tokio::test]
async fn an_insert_whose_store_fails_has_no_wait() {
    let scene = Scene::new();
    let network = scene.inserting("net-a");
    let vault = ForgetfulVault::new(scene.vault().clone());
    let mut node = RotationNode::answering(Vec::new());

    let ended = scene
        .register_on(&vault, &mut node, &network, RegisterKind::Insert)
        .await;

    assert!(matches!(ended, Ended::Failed(SdkError::Store(_))));
    assert_eq!(scene.pending(), Vec::new());
}

#[tokio::test]
async fn an_answer_that_is_neither_quota_exceeded_nor_no_answer_is_reported_with_no_wait() {
    let scene = Scene::new();
    for (index, (fault, _)) in faults().into_iter().enumerate() {
        let network = scene.inserting(&format!("net-{index}"));
        let mut node = RotationNode::answering(vec![Err(fault.clone())]);

        let ended = scene
            .register_as(&mut node, &network, RegisterKind::Insert)
            .await;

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
    scene.retry.end_every_wait();
    assert!(
        scene.pending().is_empty(),
        "a removed device waits for nothing"
    );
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
