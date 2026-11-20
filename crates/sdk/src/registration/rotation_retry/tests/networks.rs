// SPDX-License-Identifier: AGPL-3.0-only
//! One wait and one status per mailbox: a device has one mailbox per network
//! (ADR 0021 section 2.1), and the retry of one network neither shortens, nor
//! lengthens, nor clears the retry of another.

use std::time::Duration;

use super::scene::{Ended, RotationNode, Scene, quota_exceeded};
use crate::registration::RotationRetryCause;

const SIXTY_SECONDS: Duration = Duration::from_secs(60);

#[tokio::test]
async fn each_mailbox_waits_on_its_own_schedule_and_each_record_is_its_own_mailbox() {
    let scene = Scene::new();
    let net_a = scene.replacing("net-a");
    let net_b = scene.replacing("net-b");
    let mut node = RotationNode::answering(vec![
        Err(quota_exceeded()),
        Err(quota_exceeded()),
        Err(quota_exceeded()),
    ]);

    // t = 0: A is refused; its next send is due at 60 s.
    assert_eq!(scene.register(&mut node, &net_a).await, Ended::Retrying);
    // t = 60 s: A is refused again; its next wait is 120 s, due at 180 s.
    scene.advance(SIXTY_SECONDS);
    assert_eq!(scene.register(&mut node, &net_a).await, Ended::Retrying);
    // t = 60 s: B is refused for the first time: its own first wait is 60 s,
    // not the 120 s that A waits now.
    assert_eq!(scene.register(&mut node, &net_b).await, Ended::Retrying);

    // t = 120 s: A still waits, B is due and the node accepts it.
    scene.advance(SIXTY_SECONDS);
    assert_eq!(scene.register(&mut node, &net_a).await, Ended::Waiting);
    assert_eq!(node.sent(), 3, "A sent nothing at 120 s");
    assert_eq!(
        scene.register(&mut node, &net_b).await,
        Ended::Registered(2)
    );
    assert_eq!(
        scene.pending(),
        [(net_a.clone(), RotationRetryCause::QuotaExceeded, 2)],
        "the acceptance of B does not clear the status of A"
    );

    // t = 180 s: A is due and the node accepts it.
    scene.advance(SIXTY_SECONDS);
    assert_eq!(
        scene.register(&mut node, &net_a).await,
        Ended::Registered(2)
    );
    assert!(
        scene.pending().is_empty(),
        "the acceptance of A ends its status"
    );

    let id_a = scene.stored(&net_a).mailbox_id();
    let id_b = scene.stored(&net_b).mailbox_id();
    assert_ne!(id_a, id_b, "two networks, two mailboxes");
    let sent_to: Vec<_> = node
        .received()
        .iter()
        .map(|record| record.mailbox_id)
        .collect();
    assert_eq!(
        sent_to,
        [id_a, id_a, id_b, id_b, id_a],
        "every record is the registration of the mailbox of the network asked for"
    );
}

#[tokio::test]
async fn the_status_lists_every_pending_rotation_ascending_by_network() {
    let scene = Scene::new();
    let net_a = scene.replacing("net-a");
    let net_b = scene.replacing("net-b");
    let mut node = RotationNode::refusing_always(quota_exceeded());

    // B is refused first, so the order of the status is not the order of the failures.
    assert_eq!(scene.register(&mut node, &net_b).await, Ended::Retrying);
    assert_eq!(scene.register(&mut node, &net_a).await, Ended::Retrying);

    assert_eq!(
        scene.pending(),
        [
            (net_a, RotationRetryCause::QuotaExceeded, 1),
            (net_b, RotationRetryCause::QuotaExceeded, 1),
        ]
    );
}
