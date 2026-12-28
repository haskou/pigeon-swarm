// SPDX-License-Identifier: AGPL-3.0-only
//! The other devices of the account after a round (spec section 4.5.7, "The account's
//! own remaining devices", Q13; row W9 of section 3.2.1): they are told after version + 1 was
//! accepted, each once, whatever became of the messages for the contacts, and one that no node
//! took the message for is asked for again at the next wait. The tests read the order of what the
//! nodes saw, and know a request for the other devices by the own account it names.

use std::time::Duration;

use super::{
    AFTER_EVERY_DEADLINE, SEED_B,
    mesh::{Ask, MeshEvent as Event},
    outcomes,
    pacing::run_on,
    scene::Scene,
};
use pigeon_core::payload::OwnGrantBatch;

use crate::{
    error::IntroSendError,
    messenger::{PendingStep, RoundOutcome},
};

/// A scene with a correspondent, a revoked sibling, an active sibling whose
/// bundle no node serves, and a round that is due.
fn due_scene() -> Scene {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    scene.list_an_active_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    scene
}

/// Whether `event` is a request for the other devices: it names the own account.
fn is_sibling_request(scene: &Scene, event: &Event) -> bool {
    let own = *scene.account.account_id().unwrap().as_bytes();
    match event {
        Event::Asked(Ask::Doc(account) | Ask::List(account) | Ask::Bundle(account, _))
        | Event::IntroSent(account, _) => *account == own,
        Event::Registered(_) => false,
    }
}

/// The index of the first request for the other devices in the log.
fn first_sibling_request(scene: &Scene) -> Option<usize> {
    scene
        .mesh
        .events()
        .iter()
        .position(|event| is_sibling_request(scene, event))
}

#[tokio::test]
async fn the_other_devices_are_told_after_version_plus_one_was_accepted() {
    let scene = due_scene();

    scene.run().await.unwrap();

    let events = scene.mesh.events();
    let registered = events
        .iter()
        .position(|event| *event == Event::Registered(2));
    let sibling = first_sibling_request(&scene);
    assert!(registered.is_some(), "version 2 was accepted: {events:?}");
    assert!(sibling.is_some(), "they were asked for: {events:?}");
    assert!(sibling > registered, "they came first: {events:?}");
}

#[tokio::test]
async fn the_other_devices_are_not_told_while_the_registration_is_not_accepted() {
    let scene = due_scene();
    scene.mesh.take_class_u_down();

    let run = scene.run().await;

    assert_eq!(
        outcomes(&run),
        vec![RoundOutcome::Pending(PendingStep::Registration)]
    );
    assert_eq!(first_sibling_request(&scene), None);
}

#[tokio::test]
async fn a_contact_that_a_node_refuses_does_not_hold_the_other_devices() {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    let sibling = scene.list_a_reachable_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    let contact = scene.correspondents[0].bytes();
    scene.mesh.hide(contact);

    scene.run().await.unwrap();

    let own = *scene.account.account_id().unwrap().as_bytes();
    assert_eq!(scene.told(), vec![(own, sibling.id)]);
    assert_eq!(scene.armed(), vec![contact]);
}

#[tokio::test]
async fn the_round_completes_while_the_sibling_cannot_be_reached() {
    // The node serves the own list but no bundle of the sibling: no message can be sealed.
    let scene = due_scene();

    let run = scene.run().await;

    assert!(first_sibling_request(&scene).is_some(), "it was asked for");
    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed]);
    assert_eq!(scene.due_rounds(), Vec::new(), "the round is gone");
    let own = *scene.account.account_id().unwrap().as_bytes();
    assert_eq!(scene.armed(), vec![own], "it is still to be told");
}

#[tokio::test]
async fn each_other_device_gets_one_message_for_a_round() {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    let sibling = scene.list_a_reachable_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    let own = *scene.account.account_id().unwrap().as_bytes();
    let intros = |scene: &Scene| {
        scene
            .mesh
            .events()
            .into_iter()
            .filter(|event| *event == Event::IntroSent(own, sibling.id))
            .count()
    };

    let first = scene.run().await;

    assert_eq!(outcomes(&first), vec![RoundOutcome::Completed]);
    assert_eq!(intros(&scene), 1, "one blob for the one sibling");
    let again = scene.run().await;
    assert_eq!(outcomes(&again), Vec::new(), "nothing is due any more");
    assert_eq!(intros(&scene), 1, "the completed round sends no more");
}

#[tokio::test]
async fn a_sibling_refused_once_gets_the_grant_at_the_next_wait() {
    let mut scene = Scene::new(b"public", &[]);
    scene.revoke_a_sibling();
    let sibling = scene.list_a_reachable_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    let own = *scene.account.account_id().unwrap().as_bytes();
    let no_ticket = Err::<(), _>(IntroSendError::TicketRefused);
    scene.mesh.answer_intros([no_ticket]);
    let messenger = scene.messenger();

    let first = run_on(&scene, &messenger).await;

    assert_eq!(outcomes(&first), vec![RoundOutcome::Completed]);
    assert_eq!((scene.told(), scene.armed()), (Vec::new(), vec![own]));
    scene.advance(Duration::from_secs(59));
    run_on(&scene, &messenger).await.unwrap();
    assert_eq!(
        scene.mesh.intro_attempts(),
        1,
        "not before the wait is over"
    );

    scene.advance(Duration::from_secs(1));
    run_on(&scene, &messenger).await.unwrap();

    assert_eq!(scene.told(), vec![(own, sibling.id)]);
    assert_eq!(scene.armed(), Vec::<[u8; 32]>::new());
}

#[tokio::test]
async fn a_reachable_sibling_opens_its_intro_blob_and_reads_the_grant_of_the_new_version() {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    let sibling = scene.list_a_reachable_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    let own = *scene.account.account_id().unwrap().as_bytes();

    let run = scene.run().await;

    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed]);
    let blob = scene.mesh.intro_blob_for(own, sibling.id);
    assert!(blob.is_some(), "an intro blob was sent to the sibling");
    let mut outcome = sibling.opens(&scene.clock, &blob.unwrap_or_default());
    assert!(outcome.is_control(), "the blob carries no text");
    let batch = outcome.take_own_grant_batch();
    assert!(
        batch.is_some(),
        "the blob carries an own-device grant batch"
    );
    let entries = batch.map(OwnGrantBatch::into_entries).unwrap_or_default();
    assert_eq!(
        entries.len(),
        1,
        "one grant: the one of the rotated mailbox"
    );
    for entry in &entries {
        assert_eq!(entry.account_id(), &own, "from the own account");
        assert_eq!(
            entry.device_key_hash(),
            &scene
                .profile
                .signer()
                .public_key()
                .unwrap()
                .device_address_hash(),
            "from this device"
        );
        assert_eq!(entry.grant().network_id(), &scene.network);
        assert_eq!(entry.grant().registration_version(), 2);
        assert!(
            entry
                .grant()
                .check_registration(&scene.accepted_registration())
                .is_ok(),
            "mailbox, version and write key are those the node accepted"
        );
    }
}
