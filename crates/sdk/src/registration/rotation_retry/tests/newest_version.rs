// SPDX-License-Identifier: AGPL-3.0-only
//! What the retry sends (row W6 of spec section 3.2.1; ADR 0021 sections 2.3
//! and 4): the newest local version after a `QUOTA_EXCEEDED`, so rotations made
//! meanwhile coalesce into one commit; the same signed bytes after no answer,
//! because a second signature is other bytes and the node answers it `DENIED`;
//! and never a rotation of a key.

use std::time::Duration;

use super::scene::{Ended, OWN_NODE, RotationNode, Scene, quota_exceeded, stream_ended, timed_out};
use crate::error::TransportError;

const SIXTY_SECONDS: Duration = Duration::from_secs(60);

/// The first `Register` of version 2 fails with `failure`; two more rotations
/// make version 4 while it waits; after 60 s the node accepts.
async fn newest_version_after(failure: TransportError) {
    let scene = Scene::new();
    let network = scene.replacing("net-a");
    let mut node = RotationNode::answering(vec![Err(failure.clone())]);
    assert_eq!(
        scene.register(&mut node, &network).await,
        Ended::Retrying,
        "{failure}"
    );

    assert_eq!(scene.rotate_again(&network), 3);
    assert_eq!(scene.rotate_again(&network), 4);
    scene.advance(SIXTY_SECONDS);

    assert_eq!(
        scene.register(&mut node, &network).await,
        Ended::Registered(4),
        "{failure}"
    );
    assert_eq!(
        node.versions(),
        [2, 4],
        "{failure}: version 3 is never sent, the versions coalesce into version 4"
    );
    assert!(node.received().iter().all(|record| record.signature_valid));
    assert_eq!(scene.recorded_at(&network, OWN_NODE), Some(4));
    assert!(scene.pending().is_empty(), "{failure}: the status ended");
}

#[tokio::test]
async fn rotations_made_while_a_quota_exceeded_register_waits_are_sent_as_the_newest_version() {
    newest_version_after(quota_exceeded()).await;
}

#[tokio::test]
async fn rotations_made_while_a_register_with_no_answer_waits_are_sent_as_the_newest_version() {
    newest_version_after(timed_out()).await;
}

#[tokio::test]
async fn a_register_with_no_answer_is_sent_again_as_the_same_signed_bytes() {
    for first in [timed_out(), stream_ended()] {
        let scene = Scene::new();
        let network = scene.replacing("net-a");
        let mut node = RotationNode::answering(vec![Err(first.clone()), Err(timed_out())]);

        assert_eq!(scene.register(&mut node, &network).await, Ended::Retrying);
        scene.advance(SIXTY_SECONDS);
        assert_eq!(scene.register(&mut node, &network).await, Ended::Retrying);
        scene.advance(2 * SIXTY_SECONDS);
        assert_eq!(
            scene.register(&mut node, &network).await,
            Ended::Registered(2)
        );

        let received = node.received();
        assert_eq!(received.len(), 3, "{first}");
        assert!(
            received
                .iter()
                .all(|record| record.content == received[0].content),
            "{first}: every send carries the bytes signed once"
        );
        assert!(received.iter().all(|record| record.signature_valid));
        assert_eq!(scene.version(&network), 2, "{first}: no rotation");
    }
}

#[tokio::test]
async fn every_retried_record_is_the_signed_registration_of_the_mailbox_of_its_network() {
    let scene = Scene::new();
    let network = scene.replacing("net-a");
    let mut node = RotationNode::answering(vec![Err(quota_exceeded())]);

    assert_eq!(scene.register(&mut node, &network).await, Ended::Retrying);
    scene.advance(SIXTY_SECONDS);
    assert_eq!(
        scene.register(&mut node, &network).await,
        Ended::Registered(2)
    );

    let mailbox = scene.stored(&network);
    assert_eq!(node.sent(), 2);
    for record in node.received() {
        assert!(record.signature_valid, "signed by the mailbox key");
        assert_eq!(record.mailbox_id, mailbox.mailbox_id());
        assert_eq!(record.write_public_key, scene.write_public(&network));
        assert_eq!(record.version, 2);
    }
}

#[tokio::test]
async fn the_retry_never_rotates_a_key() {
    for failure in [quota_exceeded(), timed_out()] {
        let scene = Scene::new();
        let network = scene.replacing("net-a");
        let write_public = scene.write_public(&network);
        let mut node = RotationNode::refusing_always(failure.clone());

        assert_eq!(scene.register(&mut node, &network).await, Ended::Retrying);
        for wait in [60_u64, 120, 240, 480] {
            scene.advance(Duration::from_secs(wait));
            assert_eq!(scene.register(&mut node, &network).await, Ended::Retrying);
            assert_eq!(scene.version(&network), 2, "{failure}: no further version");
            assert_eq!(
                scene.write_public(&network),
                write_public,
                "{failure}: the write key is the one of the rotation"
            );
        }
        node.accepting_from_now();
        scene.advance(Duration::from_mins(16));
        assert_eq!(
            scene.register(&mut node, &network).await,
            Ended::Registered(2)
        );
        assert_eq!(scene.write_public(&network), write_public, "{failure}");
        assert_eq!(node.versions(), [2; 6], "{failure}: version 2 six times");
    }
}

#[tokio::test]
async fn a_version_a_node_accepted_is_not_sent_again() {
    let scene = Scene::new();
    let network = scene.replacing("net-a");
    let mut node = RotationNode::answering(Vec::new());

    assert_eq!(
        scene.register(&mut node, &network).await,
        Ended::Registered(2)
    );
    scene.advance(Duration::from_hours(1));
    assert_eq!(
        scene.register(&mut node, &network).await,
        Ended::Registered(2)
    );

    assert_eq!(node.sent(), 1, "a second signature would be other bytes");
}
