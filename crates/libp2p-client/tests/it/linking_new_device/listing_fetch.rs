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
        .add(id(3), pigeon_crypto::mothers::device_auth_public_key())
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
async fn each_fetch_of_the_listing_asks_every_node_once_in_order() {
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
    let count = nodes.directory_nodes.len();
    assert_eq!(
        fetched.len(),
        count * 7,
        "R3 asks every node once, then six fetches of the wait ask every node once each"
    );
    for pass in fetched.chunks(count) {
        assert_eq!(pass, nodes.directory_nodes.as_slice(), "one pass, in order");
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
    assert_eq!(
        slow.directory_dials().len(),
        1,
        "the cap ends the rotation: the second node is not asked"
    );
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
    // The directory fetch of R3 takes the time (the machine suspended in it) and
    // the reply would be late: the cut-off ends the rotation and nothing is
    // made.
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
        slow.directory_dials().len(),
        1,
        "the cut-off ends the rotation: the second node is not asked"
    );
    assert_eq!(
        scene.world.reply_mailbox().await.len(),
        0,
        "nothing was put"
    );
    scene.wiped.assert_nothing_was_made();
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
}

/// A new device whose reply went out after R3 read version 3 of the list at
/// the last two nodes, while the first node still holds the carried version 1.
/// The wait asks the first node first.
async fn replied_after_r3_read_version_3() -> Scene {
    let mut scene = Scene::confirmed().await;
    let existing = Arc::clone(&scene.world.existing);
    let another_device = existing.list_with(Some((
        pigeon_crypto::mothers::device_auth_public_key(),
        false,
    )));
    let third = existing.signed_list(3, &another_device);
    for address in &scene.world.addresses[1..] {
        publish(address, RecordKind::DeviceList, third.clone()).await;
    }
    assert_eq!(scene.reply().await, Ok(ReplyOutcome::Sent));
    scene
}

/// A connector that reaches one node only: the others are down, so one answer
/// is all a rotation gets and no other node can lift the version.
struct OnlyNode {
    reachable: String,
}

impl pigeon_sdk::port::DirectoryConnector for OnlyNode {
    type Node = <Libp2pConnector as pigeon_sdk::port::DirectoryConnector>::Node;

    async fn connect_directory(
        &self,
        entry: pigeon_sdk::port::NetworkEntry<'_>,
        address: &str,
    ) -> Result<Self::Node, pigeon_sdk::error::TransportError> {
        if address == self.reachable {
            crate::support::connector()
                .connect_directory(entry, address)
                .await
        } else {
            Err(pigeon_sdk::error::TransportError::TimedOut)
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_list_below_the_version_r3_verified_does_not_link_the_device() {
    // The stale branch: version 2 grown from the carried version 1 lists the
    // new key, and verifies against the list the wait holds; but R3 already
    // verified version 3, so a lower list is no listing of this device. Only
    // the first node answers, so the floor alone refuses it.
    let mut scene = replied_after_r3_read_version_3().await;
    let existing = Arc::clone(&scene.world.existing);
    let stale = existing.signed_list(2, &existing.list_with(Some((scene.new_key(), false))));
    publish(&scene.world.addresses[0], RecordKind::DeviceList, stale).await;
    let only_first = OnlyNode {
        reachable: scene.world.addresses[0].clone(),
    };

    let step = scene.linking.wait_step(&only_first).await.unwrap();

    assert!(is_waiting(&step), "no listing below the R3 version");
    assert_eq!(scene.linking.state(), LinkingState::Waiting);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_list_above_the_version_r3_verified_links_the_device() {
    // The twin, answered by the first node alone as well: version 4, grown from
    // the version 3 R3 verified, lists the new key.
    let mut scene = replied_after_r3_read_version_3().await;
    let existing = Arc::clone(&scene.world.existing);
    let mut devices = existing.list_with(Some((
        pigeon_crypto::mothers::device_auth_public_key(),
        false,
    )));
    devices.add(id(3), scene.new_key()).unwrap();
    let above = existing.signed_list(4, &devices);
    publish(&scene.world.addresses[0], RecordKind::DeviceList, above).await;
    let only_first = OnlyNode {
        reachable: scene.world.addresses[0].clone(),
    };

    let step = scene.linking.wait_step(&only_first).await.unwrap();

    let WaitEnd::Linked(linked) = ended(step) else {
        panic!("a verified list above the R3 version lists the device");
    };
    assert_eq!(linked.device_list().version(), 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_older_linking_list_at_the_first_node_does_not_link_when_a_later_node_revokes_the_key() {
    // The first node still serves version 2, which lists the new key; the
    // others serve version 3, which revokes it. The wait decides on every
    // answer, so the first one does not link the device.
    let mut scene = Scene::replied().await;
    let existing = Arc::clone(&scene.world.existing);
    let linking = existing.signed_list(2, &existing.list_with(Some((scene.new_key(), false))));
    let revoking = existing.signed_list(3, &existing.list_with(Some((scene.new_key(), true))));
    publish(&scene.world.addresses[0], RecordKind::DeviceList, linking).await;
    for address in &scene.world.addresses[1..] {
        publish(address, RecordKind::DeviceList, revoking.clone()).await;
    }

    let end = ended(
        scene
            .linking
            .wait_step(&crate::support::connector())
            .await
            .unwrap(),
    );

    assert_eq!(wiped_for(&end), WipeReason::Revoked);
    scene.assert_wiped();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_linking_list_served_by_every_node_links_the_device() {
    // The twin: the same list at every node, no list to contradict it.
    let mut scene = Scene::replied().await;
    let existing = Arc::clone(&scene.world.existing);
    let linking = existing.signed_list(2, &existing.list_with(Some((scene.new_key(), false))));
    for address in &scene.world.addresses {
        publish(address, RecordKind::DeviceList, linking.clone()).await;
    }

    let step = scene
        .linking
        .wait_step(&crate::support::connector())
        .await
        .unwrap();

    let WaitEnd::Linked(linked) = ended(step) else {
        panic!("a verified list that lists the key links the device");
    };
    assert_eq!(linked.device_list().version(), 2);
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
        .offer(&crate::support::connector(), &scene.code)
        .await;
    assert_eq!(refused.err(), Some(LinkingError::CodeUnknownOrExpired));
}
