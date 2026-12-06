// SPDX-License-Identifier: AGPL-3.0-only
//! The static step over many opens and networks (spec 3.2.1 rows P1 to P5;
//! ADR 0014 section 2.6.1): rotations at least 30 days apart over 120 days of
//! daily opens, the kept bytes at the intro node of every network once per
//! step, and nothing at all while the profile is open and the step has not
//! run (never on a timer).

use super::{Answer, BundleNode, CREATED, DAY, Device, GRACE, PERIOD, ROTATED, assert_rotated};

#[tokio::test]
async fn daily_opens_over_120_days_rotate_at_least_thirty_days_apart_and_never_while_a_pair_is_held()
 {
    let device = Device::published();
    let mut rotations = Vec::new();
    let mut version = device.signed_version();
    for day in 1..=120 {
        let at = CREATED + day * DAY;
        device.at(at);
        let current_before = device.current();
        let (_, node) = device.step(BundleNode::confirming()).await;
        let signed = device.signed_version();
        if signed != version {
            assert_eq!(signed, version + 1, "day {day}: one version at a time");
            assert_eq!(
                device.retired(),
                Some(current_before),
                "day {day}: the only retired pair is the one this rotation replaced"
            );
            rotations.push(at);
            version = signed;
        }
        assert!(
            node.bundles.len() <= 1,
            "day {day}: one bundle per step at most"
        );
    }

    assert_eq!(
        rotations.first(),
        Some(&ROTATED),
        "the first one at the period"
    );
    assert_eq!(rotations.len(), 4, "days 30, 60, 90 and 120: {rotations:?}");
    for pair in rotations.windows(2) {
        assert!(
            pair[1] - pair[0] >= GRACE && pair[1] - pair[0] >= PERIOD,
            "rotations {pair:?} are less than 30 days apart"
        );
    }
}

#[tokio::test]
async fn the_intro_node_of_every_network_gets_the_kept_bytes_once_per_step_and_only_one_rotation() {
    let device = Device::published();
    let old = device.current();
    device.at(ROTATED);

    let (_, first) = device
        .step(BundleNode::at(
            b"the intro node of the public network",
            Answer::TimedOut,
        ))
        .await;
    let (_, second) = device
        .step(BundleNode::at(
            b"the intro node of a private network",
            Answer::TimedOut,
        ))
        .await;

    assert_rotated(&device, old, 2, ROTATED, &first);
    assert_eq!(first.bundles.len(), 1);
    assert_eq!(
        second.only_bundle(),
        first.only_bundle(),
        "the same bytes at the other network's node"
    );
    assert_eq!(device.signed_version(), 2, "rotated once");

    device.at(ROTATED + DAY);
    for peer_id in [
        b"the intro node of the public network".as_slice(),
        b"the intro node of a private network".as_slice(),
    ] {
        let (_, node) = device.step(BundleNode::at(peer_id, Answer::TimedOut)).await;
        assert_eq!(node.only_bundle(), &device.kept_bundle(), "the next open");
    }
}

#[tokio::test]
async fn a_profile_opened_past_the_period_signs_and_writes_nothing_until_the_step_runs() {
    let device = Device::published();
    let old = device.current();
    let before = device.snapshot();

    let device = device.reopened_at(CREATED + 2 * PERIOD);
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }

    assert_eq!(device.snapshot(), before, "no timer, no rotation at open");
    let (_, node) = device.step(BundleNode::confirming()).await;
    assert_rotated(&device, old, 2, CREATED + 2 * PERIOD, &node);
}
