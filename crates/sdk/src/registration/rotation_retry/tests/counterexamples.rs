// SPDX-License-Identifier: AGPL-3.0-only
//! Counterexamples to the retry of the `Register` of a rotation
//! (spec section 3.2.1, rows W6 and W7; section 4.5.3; ADR 0021
//! section 2.3). The retry decides how long a revoked device's write key stays
//! valid at a node that has not taken the next version, so each shape is one
//! where a wrong retry keeps that key valid longer, or hides that it is valid:
//!
//! - the wait is not reset after an acceptance: the next rotation (a later
//!   revocation) inherits the 16 min wait of an old failure instead of 60 s;
//! - a refusal after a time without quota clears the status or ends the wait:
//!   the user is told nothing is pending while the node holds the old version;
//! - an inbox open that a node accepts does not end the wait: the next rotation
//!   waits out the wait of a failure the open already resolved.

use std::time::Duration;

use pigeon_proto::mailbox_v1::ErrorCode;

use super::scene::{Ended, OWN_NODE, RotationNode, Scene, quota_exceeded, timed_out};
use crate::{
    error::{SdkError, TransportError},
    registration::RotationRetryCause,
};

const SIXTY_SECONDS: Duration = Duration::from_secs(60);

/// The waits after the first four failures, in seconds: after them the wait is
/// at its 16 min cap (ADR 0021 section 2.3).
const WAITS_TO_THE_CAP: [u64; 4] = [60, 120, 240, 480];

/// A rotation whose `Register` failed until its wait reached the cap, then was
/// accepted at version 2. The next rotation (version 3) is refused once: it is
/// sent again 60 s later, not 16 min later.
#[tokio::test]
async fn after_an_acceptance_the_next_rotation_waits_60_seconds_again_not_the_old_wait() {
    let scene = Scene::new();
    let network = scene.replacing("net-a");
    let mut node = RotationNode::refusing_always(quota_exceeded());
    assert_eq!(scene.register(&mut node, &network).await, Ended::Retrying);
    for wait in WAITS_TO_THE_CAP {
        scene.advance(Duration::from_secs(wait));
        assert_eq!(
            scene.register(&mut node, &network).await,
            Ended::Retrying,
            "precondition: the failure after the wait of {wait} s"
        );
    }
    node.accepting_from_now();
    scene.advance(Duration::from_mins(16));
    assert_eq!(
        scene.register(&mut node, &network).await,
        Ended::Registered(2),
        "precondition: version 2 accepted at the cap"
    );
    assert_eq!(scene.rotate_again(&network), 3);
    let mut node = RotationNode::answering(vec![Err(quota_exceeded())]);
    assert_eq!(scene.register(&mut node, &network).await, Ended::Retrying);

    scene.advance(SIXTY_SECONDS);

    assert_eq!(
        scene.register(&mut node, &network).await,
        Ended::Registered(3),
        "the wait starts again at 60 s"
    );
}

/// A `Register` refused `QUOTA_EXCEEDED`, then, at its retry, refused
/// `REGISTRATION_CLOSED`. No node took version 2, so the key of version 1 that
/// the revoked device holds may still be valid: the rotation stays in the
/// status, with the cause of the last answer, and waits for the next send.
#[tokio::test]
async fn a_refusal_after_a_quota_exceeded_leaves_the_rotation_pending() {
    let scene = Scene::new();
    let network = scene.replacing("net-a");
    let mut node = RotationNode::answering(vec![
        Err(quota_exceeded()),
        Err(TransportError::Rejected(ErrorCode::RegistrationClosed)),
    ]);
    assert_eq!(scene.register(&mut node, &network).await, Ended::Retrying);
    scene.advance(SIXTY_SECONDS);

    let ended = scene.register(&mut node, &network).await;

    assert_eq!(ended, Ended::Retrying);
    assert_eq!(
        scene.pending(),
        [(network, RotationRetryCause::Refused, 2)],
        "the status still names the rotation"
    );
}

/// A `Register` refused `QUOTA_EXCEEDED`; then the inbox open registers the
/// same version, and the node accepts. The status is gone and so is the wait:
/// the next rotation is sent at once.
#[tokio::test]
async fn an_inbox_open_that_a_node_accepts_ends_the_status_and_the_wait() {
    let scene = Scene::new();
    let network = scene.replacing("net-a");
    let mut node = RotationNode::refusing_always(quota_exceeded());
    assert_eq!(scene.register(&mut node, &network).await, Ended::Retrying);
    assert_eq!(scene.pending().len(), 1, "precondition: pending");
    node.accepting_from_now();

    let opened = scene
        .retry
        .ensure_registered(
            &mut node,
            OWN_NODE,
            scene.vault(),
            &scene.clock,
            scene.stored(&network),
        )
        .await
        .unwrap();

    assert_eq!(opened.registration_version(), 2);
    assert!(scene.pending().is_empty(), "the acceptance ends the status");
    assert_eq!(scene.rotate_again(&network), 3);
    assert_eq!(
        scene.register(&mut node, &network).await,
        Ended::Registered(3),
        "no wait is left from the resolved failure"
    );
}

/// The node was down at the deadline, so nothing was signed yet; then the inbox
/// signs the version and gets no answer. The node may hold those bytes: the
/// retry sends the same ones, or a node that holds them answers `DENIED` and
/// the device makes a version for nothing.
#[tokio::test]
async fn the_bytes_the_inbox_signed_during_a_wait_are_the_bytes_the_retry_sends() {
    let scene = Scene::new();
    let network = scene.replacing("net-a");
    scene
        .retry
        .failed_with_no_send(&network, RotationRetryCause::NoAnswer, &scene.clock);
    let mut node = RotationNode::answering(vec![Err(timed_out())]);

    let opened = scene
        .retry
        .ensure_registered(
            &mut node,
            OWN_NODE,
            scene.vault(),
            &scene.clock,
            scene.stored(&network),
        )
        .await;

    assert!(
        matches!(opened, Err(SdkError::Transport(TransportError::TimedOut))),
        "the inbox gives up at the first failure"
    );
    assert_eq!(
        scene.pending(),
        vec![(network.clone(), RotationRetryCause::NoAnswer, 1)],
        "the send of the inbox is no attempt of the retry"
    );
    scene.advance(Duration::from_secs(60));
    assert_eq!(
        scene.register(&mut node, &network).await,
        Ended::Registered(2)
    );
    assert_eq!(node.versions(), vec![2, 2]);
    assert_eq!(node.received()[0].content, node.received()[1].content);
    assert_eq!(scene.version(&network), 2, "no further version");
}
