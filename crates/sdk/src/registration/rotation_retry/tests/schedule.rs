// SPDX-License-Identifier: AGPL-3.0-only
//! The schedule of the retry (row W6 of spec section 3.2.1; ADR 0021 sections
//! 2.3 and 4): 60 s after the first failure, the wait doubling up to 16 min, no
//! end while the node may still accept the old write key. The expected waits are
//! literals of the spec, not read from the module that holds the values.

use std::time::Duration;

use super::scene::{
    Ended, ONE_MILLISECOND, OTHER_NODE, OWN_NODE, RotationNode, Scene, quota_exceeded,
    stream_ended, timed_out,
};
use crate::error::TransportError;

/// The waits between the sends of one `Register`, in seconds: 60 doubling,
/// then the 16 min cap (ADR 0021 section 2.3).
const WAITS_SECONDS: [u64; 7] = [60, 120, 240, 480, 960, 960, 960];

const SIXTY_SECONDS: Duration = Duration::from_secs(60);

/// How often the run of the rotation calls the retry (`ROTATION_TICK` of the
/// executor of PS-808).
const TICK: Duration = Duration::from_secs(10);

/// A call at `wait` minus one millisecond sends nothing; one millisecond later
/// it sends, and the node refuses again.
async fn walk_the_schedule(failure: TransportError) {
    let scene = Scene::new();
    let network = scene.replacing("net-a");
    let mut node = RotationNode::refusing_always(failure);
    assert_eq!(
        scene.register(&mut node, &network).await,
        Ended::Retrying,
        "the first send"
    );
    let mut sent = 1;
    for wait in WAITS_SECONDS {
        scene.advance(Duration::from_secs(wait).saturating_sub(ONE_MILLISECOND));
        assert_eq!(
            scene.register(&mut node, &network).await,
            Ended::Waiting,
            "one millisecond before the wait of {wait} s is over"
        );
        assert_eq!(node.sent(), sent, "nothing is sent while waiting");
        scene.advance(ONE_MILLISECOND);
        assert_eq!(
            scene.register(&mut node, &network).await,
            Ended::Retrying,
            "the wait of {wait} s is over"
        );
        sent += 1;
        assert_eq!(node.sent(), sent, "one send after the wait of {wait} s");
    }
}

#[tokio::test]
async fn a_quota_exceeded_register_is_sent_again_after_60_seconds_and_not_before() {
    let scene = Scene::new();
    let network = scene.replacing("net-a");
    let mut node = RotationNode::answering(vec![Err(quota_exceeded())]);

    assert_eq!(scene.register(&mut node, &network).await, Ended::Retrying);
    assert_eq!(node.sent(), 1);
    scene.advance(SIXTY_SECONDS.saturating_sub(ONE_MILLISECOND));
    assert_eq!(scene.register(&mut node, &network).await, Ended::Waiting);
    assert_eq!(node.sent(), 1, "nothing is sent before 60 s");
    scene.advance(ONE_MILLISECOND);

    assert_eq!(
        scene.register(&mut node, &network).await,
        Ended::Registered(2)
    );
    assert_eq!(node.sent(), 2, "one send after 60 s");
    assert_eq!(scene.recorded_at(&network, OWN_NODE), Some(2));
    assert_eq!(
        scene.recorded_at(&network, OTHER_NODE),
        None,
        "the acceptance is recorded for the node that gave it"
    );
}

#[tokio::test]
async fn a_register_with_no_answer_is_sent_again_after_60_seconds_and_not_before() {
    for failure in [timed_out(), stream_ended()] {
        let scene = Scene::new();
        let network = scene.replacing("net-a");
        let mut node = RotationNode::answering(vec![Err(failure.clone())]);

        assert_eq!(
            scene.register(&mut node, &network).await,
            Ended::Retrying,
            "{failure}"
        );
        scene.advance(SIXTY_SECONDS.saturating_sub(ONE_MILLISECOND));
        assert_eq!(scene.register(&mut node, &network).await, Ended::Waiting);
        assert_eq!(node.sent(), 1, "{failure}: nothing is sent before 60 s");
        scene.advance(ONE_MILLISECOND);

        assert_eq!(
            scene.register(&mut node, &network).await,
            Ended::Registered(2),
            "{failure}"
        );
        assert_eq!(node.sent(), 2, "{failure}");
    }
}

#[tokio::test]
async fn the_wait_after_a_quota_exceeded_doubles_to_the_cap_of_16_minutes() {
    walk_the_schedule(quota_exceeded()).await;
}

#[tokio::test]
async fn the_wait_after_no_answer_doubles_to_the_cap_of_16_minutes() {
    walk_the_schedule(timed_out()).await;
}

#[tokio::test]
async fn the_retry_never_gives_up_while_the_node_keeps_refusing() {
    let scene = Scene::new();
    let network = scene.replacing("net-a");
    let mut node = RotationNode::refusing_always(quota_exceeded());
    assert_eq!(scene.register(&mut node, &network).await, Ended::Retrying);

    // 60 more failures, each at the cap: about 16 hours, never an end.
    for round in 1..=60_usize {
        scene.advance(Duration::from_mins(16));
        assert_eq!(
            scene.register(&mut node, &network).await,
            Ended::Retrying,
            "failure {round} is retried again"
        );
        assert_eq!(node.sent(), round + 1);
    }
    assert_eq!(scene.pending().len(), 1, "the status stays");

    node.accepting_from_now();
    scene.advance(Duration::from_mins(16));
    assert_eq!(
        scene.register(&mut node, &network).await,
        Ended::Registered(2)
    );
    assert!(scene.pending().is_empty(), "the acceptance ends the status");
}

#[tokio::test]
async fn a_clock_set_back_does_not_stretch_the_wait_by_more_than_one_tick() {
    let scene = Scene::new();
    let network = scene.replacing("net-a");
    let mut node = RotationNode::answering(vec![Err(quota_exceeded())]);
    assert_eq!(scene.register(&mut node, &network).await, Ended::Retrying);

    // The clock reads an hour earlier. The run calls the retry every tick: the
    // 60 s are 60 s of the new reading at most, plus that tick, never an hour
    // and a minute (a revoked sibling would keep a valid write key that long).
    scene.clock.set_back(Duration::from_hours(1));
    let mut ended = Ended::Waiting;
    for _tick in 1..=7 {
        scene.advance(TICK);
        ended = scene.register(&mut node, &network).await;
        if ended != Ended::Waiting {
            break;
        }
    }

    assert_eq!(
        ended,
        Ended::Registered(2),
        "sent within 70 s of the set-back"
    );
    assert_eq!(node.sent(), 2);
}
