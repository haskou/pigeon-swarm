// SPDX-License-Identifier: AGPL-3.0-only
//! The reply to the existing device and the wait for the listing, to its end or its wipe.

use crate::support::ids::sdk_device;
use pigeon_crypto::clock::{Timer, timeout};
use pigeon_crypto::identity_records::linking_bundle::temporary_id::LinkingTemporaryId;
use pigeon_platform::timer::TokioTimer;

use super::*;

#[tokio::test(flavor = "multi_thread")]
async fn the_reply_reaches_the_existing_device_and_the_listing_links_the_new_one() {
    let mut scene = Scene::replied().await;
    assert!(
        scene.invitation_is_closed().await,
        "N7: the invitation is closed"
    );
    existing_holds_the_reply(&mut scene).await;
    scene
        .existing_device
        .lock()
        .await
        .pending()
        .expect("pending")
        .confirm_account_number();
    // Before the listing there is nothing to link.
    let step = scene
        .linking
        .wait_step(&crate::support::connector())
        .await
        .unwrap();
    assert!(is_waiting(&step));

    // A6 to A9 through the one public entry: the reply is checked against the
    // list fetched now, `DeviceList` v2 is signed and published, and the grants
    // are stored after it (the cached list of `Scene` is not given to it).
    let existing = Arc::clone(&scene.world.existing);
    let mut directory = DirectoryClient::new(
        crate::support::connector()
            .connect_directory(
                pigeon_sdk::port::NetworkEntry::public(),
                &scene.world.addresses[0],
            )
            .await
            .unwrap(),
    );
    let listed = existing
        .lock()
        .await
        .apply_reply(StepFour {
            directory: &mut directory,
            profile: &*existing.profile().await,
            account: &existing.handle,
            identity_doc: &existing.verified_doc,
            identity_doc_bytes: &existing.identity_doc,
            held_device_list: &existing.held_list(),
        })
        .await
        .expect("A6 to A9")
        .expect("a held, confirmed reply");
    assert_eq!(listed.device_key(), &sdk_key(&scene.new_key()));
    assert_eq!(listed.device_id(), sdk_device(id(2)));
    assert_eq!(listed.list_version(), 2);
    let stored = existing.profile().await.received_grants_for_test().unwrap();
    let [(_, granted)] = stored.as_slice() else {
        panic!("one mailbox grant per network");
    };
    assert!(scene.existing_device.lock().await.pending().is_none());

    let served = list_bytes(
        directory
            .fetch_device_list(*existing.account_id().as_bytes())
            .await
            .unwrap(),
    );
    for address in &scene.world.addresses[1..] {
        publish(address, RecordKind::DeviceList, served.clone()).await;
    }
    let WaitEnd::Linked(linked) = ended(
        scene
            .linking
            .wait_step(&crate::support::connector())
            .await
            .unwrap(),
    ) else {
        panic!("the verified listing lists the device");
    };
    assert_eq!(linked.device_id(), sdk_device(id(2)));
    assert_eq!(linked.draft().device_key(), sdk_key(&scene.new_key()));
    assert_eq!(
        scene.wiped.erase_calls.load(Ordering::SeqCst),
        0,
        "nothing is wiped"
    );
    assert!(
        super::memory_draft::is_registered(&scene.world.addresses[0], granted).await,
        "the new device's mailbox is registered at its own node"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_reply_of_a_temporary_identity_carries_the_zero_claim() {
    let scene = Scene::replied().await;
    let blobs = scene.world.reply_mailbox().await;
    let [blob] = blobs.as_slice() else {
        panic!("one reply expected, got {}", blobs.len());
    };
    // The temporary identity has no PQ key: its one reply claims the fixed
    // all-zero value, so one reply has one header (ADR 0025 section 2.8.4).
    let envelope = Envelope::decode(blob).unwrap();
    assert_eq!(envelope.sender_claim, TEMPORARY_SENDER_CLAIM);
    assert_eq!(envelope.sender_claim.as_bytes(), &[0; 32]);
    let mut device = scene.existing_device.lock().await;
    let pending = device.pending().expect("pending");
    assert_eq!(
        LinkingTemporaryId::of(&envelope.sender_identity).as_bytes(),
        pending.temporary_id().as_bytes()
    );
    assert_eq!(envelope.sender_device, DeviceId::new(1).unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_made_or_sent_before_the_account_number_is_confirmed() {
    let mut scene = Scene::accepted().await;
    assert_eq!(scene.reply().await, Err(LinkingError::NotConfirmed));
    assert_eq!(scene.linking.state(), LinkingState::Accepted);
    scene.wiped.assert_nothing_was_made();
    assert_eq!(scene.world.reply_mailbox().await.len(), 0);
    assert!(
        scene.invitation_is_closed().await,
        "N7: closed at the acceptance, not at the reply"
    );
    scene.linking.confirm_account_number().unwrap();
    assert_eq!(scene.reply().await, Ok(ReplyOutcome::Sent));
    assert_eq!(scene.world.reply_mailbox().await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_existing_device_timing_out_after_the_reply_ends_in_the_deadline_wipe() {
    let mut scene = Scene::replied().await;
    existing_holds_the_reply(&mut scene).await;
    // The existing device lets its pending state time out (LV10).
    scene.existing_monotonic.advance(REPLY_DEADLINE);
    assert!(scene.existing_device.lock().await.pending().is_none());
    // No pending linking, so no confirmed reply and no new list.

    // The new device sees only the old list for the whole wait.
    scene.monotonic.advance(Duration::from_secs(60));
    assert!(is_waiting(
        &scene
            .linking
            .wait_step(&crate::support::connector())
            .await
            .unwrap()
    ));
    scene.monotonic.advance(
        NEW_DEVICE_WAIT
            .saturating_sub(Duration::from_secs(60))
            .saturating_sub(Duration::from_nanos(1)),
    );
    assert!(is_waiting(
        &scene
            .linking
            .wait_step(&crate::support::connector())
            .await
            .unwrap()
    ));
    scene.monotonic.advance(Duration::from_nanos(1));
    let end = ended(
        scene
            .linking
            .wait_step(&crate::support::connector())
            .await
            .unwrap(),
    );
    assert_eq!(wiped_for(&end), WipeReason::Deadline);
    scene.assert_wiped();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_existing_device_cancelling_after_the_reply_ends_in_the_deadline_wipe() {
    let mut scene = Scene::replied().await;
    existing_holds_the_reply(&mut scene).await;
    scene.existing_device.lock().await.cancel_pending();
    assert!(scene.existing_device.lock().await.pending().is_none());

    // Nothing tells the new device: it waits, then the cap wipes it.
    scene.monotonic.advance(Duration::from_mins(5));
    assert!(is_waiting(
        &scene
            .linking
            .wait_step(&crate::support::connector())
            .await
            .unwrap()
    ));
    scene.monotonic.advance(Duration::from_mins(7));
    let end = scene
        .linking
        .wait(&crate::support::connector())
        .await
        .unwrap();
    assert_eq!(wiped_for(&end), WipeReason::Deadline);
    scene.assert_wiped();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_verified_newer_list_that_revokes_the_key_wipes_before_the_deadline() {
    let mut scene = Scene::replied().await;
    let list = scene.world.existing.signed_list(
        2,
        &scene
            .world
            .existing
            .list_with(Some((scene.new_key(), true))),
    );
    scene.world.publish_list(list).await;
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
async fn a_newer_list_that_does_not_name_the_key_does_not_end_the_wait() {
    let mut scene = Scene::replied().await;
    let list = scene
        .world
        .existing
        .signed_list(2, &scene.world.existing.list_with(None));
    scene.world.publish_list(list).await;
    assert!(is_waiting(
        &scene
            .linking
            .wait_step(&crate::support::connector())
            .await
            .unwrap()
    ));
    assert_eq!(scene.linking.state(), LinkingState::Waiting);
    assert!(scene.linking.holds_secrets());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_user_cancelling_during_the_wait_wipes_everything() {
    let mut scene = Scene::replied().await;
    let handle = scene.linking.cancel_handle();
    let canceller = async move {
        TokioTimer.sleep(Duration::from_millis(300)).await;
        handle.cancel();
    };
    // Bounded, so a cancel that is ignored fails the test instead of waiting
    // out the 12 minutes of the wait.
    let connector = crate::support::connector();
    let waiting = timeout(
        &TokioTimer,
        Duration::from_secs(30),
        scene.linking.wait(&connector),
    );
    let (end, ()) = tokio::join!(waiting, canceller);
    let end = end.expect("the cancel ended the wait").unwrap();
    assert_eq!(wiped_for(&end), WipeReason::Cancelled);
    scene.assert_wiped();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_suspend_jump_ends_the_wait_even_when_the_listing_is_there() {
    let mut scene = Scene::replied().await;
    let list = scene.world.existing.signed_list(
        2,
        &scene
            .world
            .existing
            .list_with(Some((scene.new_key(), false))),
    );
    scene.world.publish_list(list).await;
    // The machine slept: the suspend-counting clock counts it.
    scene.monotonic.advance(NEW_DEVICE_WAIT);
    let end = ended(
        scene
            .linking
            .wait_step(&crate::support::connector())
            .await
            .unwrap(),
    );
    assert_eq!(
        wiped_for(&end),
        WipeReason::Deadline,
        "a hard cap: no list moves it"
    );
    scene.assert_wiped();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reply_that_would_go_later_than_ten_minutes_after_the_acceptance_is_not_sent() {
    let mut scene = Scene::confirmed().await;
    scene
        .monotonic
        .advance(REPLY_DEADLINE + Duration::from_secs(1));
    assert_eq!(
        scene.reply().await,
        Ok(ReplyOutcome::Wiped(WipeReason::ReplyTooLate))
    );
    assert_eq!(scene.world.reply_mailbox().await.len(), 0);
    scene.wiped.assert_nothing_was_made();
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
    assert!(scene.invitation_is_closed().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reply_exactly_ten_minutes_after_the_acceptance_is_still_sent() {
    let mut scene = Scene::confirmed().await;
    scene.monotonic.advance(REPLY_DEADLINE);
    assert_eq!(scene.reply().await, Ok(ReplyOutcome::Sent));
    assert_eq!(scene.world.reply_mailbox().await.len(), 1);
}
