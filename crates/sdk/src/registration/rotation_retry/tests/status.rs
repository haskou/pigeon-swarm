// SPDX-License-Identifier: AGPL-3.0-only
//! The status of a pending rotation (row `retrying` of
//! the own-key states of spec section 3.2.1): it appears after the first
//! refusal, says why and how often, clears when a node accepts, and carries no
//! key material.

use std::time::Duration;

use super::scene::{Ended, RotationNode, Scene, quota_exceeded, stream_ended, timed_out};
use crate::test_support::seed::hex;
use crate::{error::TransportError, registration::RotationRetryCause};

const SIXTY_SECONDS: Duration = Duration::from_secs(60);

/// No status before the first refusal; one right after it; none once a node
/// accepted.
async fn status_follows(failure: TransportError, cause: RotationRetryCause) {
    let scene = Scene::new();
    let network = scene.replacing("net-a");
    let mut node = RotationNode::answering(vec![Err(failure.clone())]);
    assert!(scene.pending().is_empty(), "nothing was refused yet");

    assert_eq!(
        scene.register(&mut node, &network).await,
        Ended::Retrying,
        "{failure}"
    );
    assert_eq!(
        scene.pending(),
        [(network.clone(), cause, 1)],
        "{failure}: the status appears after the first refusal"
    );

    scene.advance(SIXTY_SECONDS);
    assert_eq!(
        scene.register(&mut node, &network).await,
        Ended::Registered(2)
    );
    assert!(
        scene.pending().is_empty(),
        "{failure}: the status clears when the node accepts"
    );
}

#[tokio::test]
async fn the_status_of_a_quota_exceeded_register_appears_and_clears_when_the_node_accepts() {
    status_follows(quota_exceeded(), RotationRetryCause::QuotaExceeded).await;
}

#[tokio::test]
async fn the_status_of_a_register_with_no_answer_appears_and_clears_when_the_node_accepts() {
    status_follows(timed_out(), RotationRetryCause::NoAnswer).await;
    status_follows(stream_ended(), RotationRetryCause::NoAnswer).await;
}

#[tokio::test]
async fn the_status_counts_the_failed_sends_and_names_the_cause_of_the_last() {
    let scene = Scene::new();
    let network = scene.replacing("net-a");
    let mut node = RotationNode::answering(vec![
        Err(quota_exceeded()),
        Err(timed_out()),
        Err(quota_exceeded()),
    ]);

    assert_eq!(scene.register(&mut node, &network).await, Ended::Retrying);
    assert_eq!(
        scene.pending(),
        [(network.clone(), RotationRetryCause::QuotaExceeded, 1)]
    );

    // A call that waits is no attempt: the count stays.
    scene.advance(Duration::from_secs(1));
    assert_eq!(scene.register(&mut node, &network).await, Ended::Waiting);
    assert_eq!(
        scene.pending(),
        [(network.clone(), RotationRetryCause::QuotaExceeded, 1)]
    );

    scene.advance(Duration::from_secs(59));
    assert_eq!(scene.register(&mut node, &network).await, Ended::Retrying);
    assert_eq!(
        scene.pending(),
        [(network.clone(), RotationRetryCause::NoAnswer, 2)]
    );

    scene.advance(2 * SIXTY_SECONDS);
    assert_eq!(scene.register(&mut node, &network).await, Ended::Retrying);
    assert_eq!(
        scene.pending(),
        [(network.clone(), RotationRetryCause::QuotaExceeded, 3)]
    );

    // One signature per version, whatever the cause of the failure: a second
    // signature is other bytes, which a node that kept the first answers DENIED
    // (ADR 0021 section 2.3).
    let received = node.received();
    assert_eq!(node.versions(), [2, 2, 2]);
    assert!(
        received
            .iter()
            .all(|record| record.content == received[0].content),
        "every send of version 2 carries the bytes signed once"
    );
}

#[tokio::test]
async fn the_status_names_no_key_and_no_mailbox() {
    for cause in [
        RotationRetryCause::QuotaExceeded,
        RotationRetryCause::NoAnswer,
        RotationRetryCause::Refused,
        RotationRetryCause::GrantMessages,
        RotationRetryCause::LocalFailure,
    ] {
        names_no_key_and_no_mailbox(cause).await;
    }
}

/// The status of a rotation whose `Register` was signed and sent, and whose
/// last failure is of `cause`.
async fn names_no_key_and_no_mailbox(cause: RotationRetryCause) {
    let scene = Scene::new();
    let network = scene.replacing("net-a");
    let mut node = RotationNode::answering(vec![Err(quota_exceeded())]);

    assert_eq!(scene.register(&mut node, &network).await, Ended::Retrying);
    scene
        .retry
        .failed_with_no_send(&network, cause, &scene.clock);

    let shown = format!("{:?}", scene.retry.status());
    assert!(
        shown.contains(&format!("{cause:?}")),
        "the status is there to be read: {shown}"
    );
    // The Debug text of a mailbox id and of a mailbox key shows only its first
    // 4 bytes, so a search for the full hex finds nothing even in a status that
    // leaks. Search for that redacted form and for the 4-byte prefix instead.
    // The record is MK_public (33 bytes), the version (8), WK_public (33) and
    // the signature (64).
    let content = &node.received()[0].content;
    let mailbox = scene.stored(&network);
    let mailbox_id = mailbox.mailbox_id();
    let leaks = [
        (
            "mailbox id",
            format!("{mailbox_id:?}"),
            hex(&mailbox_id.as_bytes()[..4]),
        ),
        (
            "MK_public",
            format!("{:?}", mailbox.mailbox_public_key()),
            hex(&content[..4]),
        ),
        (
            "WK_public",
            format!("{:?}", scene.write_public(&network)),
            hex(&content[41..45]),
        ),
    ];
    for (name, debug, prefix) in leaks {
        assert!(
            !shown.contains(&debug),
            "the status shows the {name} as {debug}: {shown}"
        );
        assert!(
            !shown.contains(&prefix),
            "the status shows the first bytes of the {name}: {shown}"
        );
    }
}
