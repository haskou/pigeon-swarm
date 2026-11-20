// SPDX-License-Identifier: AGPL-3.0-only
//! The R3 fetch of the listing, its node choice and its caps.

use super::*;

#[tokio::test(flavor = "multi_thread")]
async fn r3_no_reply_is_sent_when_the_initiator_is_no_longer_active() {
    let mut scene = Scene::confirmed().await;
    // A sibling revoked the existing device after it provisioned.
    let mut devices = DeviceSet::new();
    devices
        .add(id(1), scene.world.existing.public_key())
        .unwrap();
    devices.revoke(&scene.world.existing.public_key()).unwrap();
    devices
        .add(
            id(3),
            DeviceAuthKey::generate_for_tests()
                .unwrap()
                .public_key()
                .unwrap(),
        )
        .unwrap();
    let list = scene.world.existing.signed_list(2, &devices);
    scene.world.publish_list(list).await;
    let recording = Recording::new();
    let nodes = scene.world.nodes();
    assert_eq!(
        scene
            .linking
            .send_reply(&recording, &scene.drafter, &nodes)
            .await,
        Ok(ReplyOutcome::Wiped(WipeReason::InitiatorNotActive))
    );
    // R3 comes before anything is made or registered (R10).
    scene.wiped.assert_nothing_was_made();
    assert_eq!(recording.own_connections(), 0, "no mailbox was registered");
    assert!(
        scene.world.reply_mailbox().await.is_empty(),
        "no reply was put"
    );
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
    assert!(scene.invitation_is_closed().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn each_fetch_of_the_listing_uses_a_different_node_than_the_one_before() {
    let mut scene = Scene::confirmed().await;
    let recording = Recording::new();
    let nodes = scene.world.nodes();
    assert_eq!(
        scene
            .linking
            .send_reply(&recording, &scene.drafter, &nodes)
            .await,
        Ok(ReplyOutcome::Sent)
    );
    for _ in 0..6 {
        assert!(is_waiting(
            &scene.linking.wait_step(&recording).await.unwrap()
        ));
    }
    let fetched = recording.directory_dials();
    assert_eq!(fetched.len(), 7, "R3 and six fetches of the wait");
    for pair in fetched.windows(2) {
        assert_ne!(pair[0], pair[1], "never the same node twice in a row");
    }
    for address in &nodes.directory_nodes {
        assert!(fetched.contains(address), "every node is used: {address}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fetch_that_runs_past_the_cap_does_not_link_even_with_the_listing_there() {
    let mut scene = Scene::replied().await;
    let list = scene.world.existing.signed_list(
        2,
        &scene
            .world
            .existing
            .list_with(Some((scene.new_key(), false))),
    );
    scene.world.publish_list(list).await;
    scene
        .monotonic
        .advance(NEW_DEVICE_WAIT.saturating_sub(Duration::from_secs(1)));
    // The node answers, but only after the cap passed (a long suspend inside
    // the fetch): the answer is not used.
    let monotonic = Arc::clone(&scene.monotonic);
    let slow = Recording::new().on_directory(move || monotonic.advance(Duration::from_secs(2)));
    let end = ended(scene.linking.wait_step(&slow).await.unwrap());
    assert_eq!(wiped_for(&end), WipeReason::Deadline);
    scene.assert_wiped();
}

#[tokio::test(flavor = "multi_thread")]
async fn at_the_cap_no_directory_node_is_asked() {
    let mut scene = Scene::replied().await;
    scene.monotonic.advance(NEW_DEVICE_WAIT);
    let recording = Recording::new();
    let end = ended(scene.linking.wait_step(&recording).await.unwrap());
    assert_eq!(wiped_for(&end), WipeReason::Deadline);
    assert_eq!(
        recording.directory_dials().len(),
        0,
        "no fetch past the cap"
    );
    scene.assert_wiped();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reply_that_becomes_late_while_it_is_prepared_is_not_sent() {
    let mut scene = Scene::confirmed().await;
    // The check just before the put is the last one: the directory fetch of R3
    // takes the time (the machine suspended in it) and the reply would be late.
    let monotonic = Arc::clone(&scene.monotonic);
    let slow = Recording::new()
        .on_directory(move || monotonic.advance(REPLY_DEADLINE + Duration::from_secs(1)));
    let nodes = scene.world.nodes();
    let outcome = scene
        .linking
        .send_reply(&slow, &scene.drafter, &nodes)
        .await;
    assert_eq!(outcome, Ok(ReplyOutcome::Wiped(WipeReason::ReplyTooLate)));
    assert_eq!(
        scene.world.reply_mailbox().await.len(),
        0,
        "nothing was put"
    );
    scene.assert_wiped();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_offer_after_the_acceptance_is_refused_at_the_node() {
    let scene = Scene::accepted().await;
    let other = LinkingHolder::new(
        Arc::clone(&scene.clock),
        Arc::clone(&scene.existing_monotonic) as Arc<dyn MonotonicClock>,
    );
    let refused = other
        .lock()
        .await
        .offer(&Libp2pConnector, &scene.code, CodeOrigin::Scanned)
        .await;
    assert_eq!(refused.err(), Some(LinkingError::CodeUnknownOrExpired));
}
