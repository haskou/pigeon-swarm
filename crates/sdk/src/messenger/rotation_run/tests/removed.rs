// SPDX-License-Identifier: AGPL-3.0-only
//! A device whose own key is revoked is a removed device and not a remaining
//! one (spec section 4.5.7, "Rules of the pending mark"; ADR 0027 sections 2.4
//! and 2.8 point 4; rows W11 and D16): it rotates nothing, and it sends nothing
//! (the `SendPermit` refusal).

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_proto::directory::RecordKind;

use super::{
    AFTER_EVERY_DEADLINE, SEED_B, SEED_C, due_scene, outcomes,
    pacing::run_on,
    scene::{Scene, two_node_roles},
    telling::{network, scene_with},
};
use crate::{
    error::SdkError,
    faulty::{Connection, FaultPlan, Faulty, Op, Rule},
    identifiers::NetworkId as SdkNetworkId,
    messenger::{FanoutReport, Messenger, RoundOutcome},
};

/// A scene with a mark whose deadline passed and then the removal of this
/// device by a list the device observed.
fn removed_scene() -> Scene {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    scene.remove_this_device();
    scene
}

#[tokio::test]
async fn a_device_whose_own_key_is_revoked_rotates_nothing() {
    let scene = removed_scene();
    let before = scene.mailbox();

    let run = scene.run().await;

    assert_eq!(outcomes(&run), Vec::new(), "no round runs");
    let after = scene.mailbox();
    assert_eq!(after.registration_version(), before.registration_version());
    assert_eq!(
        MailboxWriteKey::public_key(after.write_key()).unwrap(),
        MailboxWriteKey::public_key(before.write_key()).unwrap(),
        "the write key did not change"
    );
    assert_eq!(scene.mesh.registered_versions(), Vec::<u64>::new());
}

#[tokio::test]
async fn a_removed_device_sends_nothing_and_asks_no_node() {
    let scene = removed_scene();

    let run = scene.run().await;

    assert_eq!(run, Err(SdkError::OwnDeviceRemoved));
    assert_eq!(scene.mesh.connections(), 0, "no connection of any class");
}

#[tokio::test]
async fn a_device_removed_after_its_registration_tells_nobody() {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    scene.mesh.take_directory_down();
    let first = scene.run().await;
    assert_eq!(outcomes(&first), vec![RoundOutcome::Completed]);
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
    scene.remove_this_device();
    scene.mesh.bring_directory_up();

    let second = scene.run().await;

    assert_eq!(second, Err(SdkError::OwnDeviceRemoved));
    assert_eq!(scene.told(), Vec::new());
    assert_eq!(
        scene.mesh.registered_versions(),
        vec![2],
        "nothing more is registered"
    );
}

/// Whether the registration or the contacts wait: once the device learned its removal, no attempt
/// comes and no wait is shown.
#[tokio::test]
async fn a_device_removed_while_its_round_waits_opens_no_connection_and_shows_no_waiting_round() {
    for the_contacts_wait in [false, true] {
        let mut scene = due_scene();
        let removal = scene.sign_the_removal_of_this_device();
        let network = SdkNetworkId::from_proto(scene.network.clone());
        let messenger = scene.messenger();
        if the_contacts_wait {
            scene.mesh.take_directory_down();
        } else {
            scene.mesh.take_class_u_down();
        }
        messenger
            .run_due_rotations(&network, &two_node_roles())
            .await
            .unwrap();
        assert_eq!(messenger.rotation_status().len(), 1, "one waits");
        let dialled = scene.mesh.connections();
        scene.mesh.bring_class_u_up();
        scene.mesh.bring_directory_up();

        scene.observe_own_list(&removal);
        scene.advance(Duration::from_secs(60));
        let run = messenger
            .run_due_rotations(&network, &two_node_roles())
            .await;

        assert_eq!(run, Err(SdkError::OwnDeviceRemoved));
        assert_eq!(scene.mesh.connections(), dialled);
        assert_eq!(messenger.rotation_status(), Vec::new());
    }
}

/// Both nodes serve an own list that revokes this device: only the fetch of the own list, after
/// version 2 was registered, reads it.
fn scene_whose_nodes_know_the_removal() -> Scene {
    let mut scene = due_scene();
    scene.serve_own_records();
    let removal = scene.sign_the_removal_of_this_device();
    let own = *scene.account.account_id().unwrap().as_bytes();
    scene
        .mesh
        .serve_record(own, RecordKind::DeviceList, removal);
    scene
}

#[tokio::test]
async fn a_removal_the_run_learns_from_the_own_list_ends_it_with_no_further_key() {
    let scene = scene_whose_nodes_know_the_removal();

    let run = scene.run().await;

    assert_eq!(run, Err(SdkError::OwnDeviceRemoved));
    assert_eq!(scene.mailbox().registration_version(), 2, "no further key");
    assert_eq!(scene.mesh.registrations_sent(), vec![2]);
}

#[tokio::test]
async fn a_removal_learned_after_the_wait_leaves_nothing_waiting_in_the_status() {
    let scene = scene_whose_nodes_know_the_removal();
    scene.mesh.take_directory_down();
    let messenger = scene.messenger();
    run_on(&scene, &messenger).await.unwrap();
    assert_eq!(messenger.rotation_status().len(), 1, "the contacts wait");
    scene.mesh.bring_directory_up();

    let mut ended = Vec::new();
    for _tick in 0..7 {
        scene.advance(Duration::from_secs(10));
        ended.push(run_on(&scene, &messenger).await);
    }

    assert!(ended.contains(&Err(SdkError::OwnDeviceRemoved)));
    assert_eq!(messenger.rotation_status(), Vec::new());
}

/// Tells the contacts of `scene`, while this device learns its removal at the first call of `op`.
async fn told_while_the_removal_is_learned(
    scene: &mut Scene,
    op: Op,
) -> Result<FanoutReport, SdkError> {
    let removal = scene.sign_the_removal_of_this_device();
    crate::profile::test_mailboxes::register_at_the_test_node(&scene.profile, &scene.network);
    for contact in &scene.correspondents {
        scene.profile.plant_fanout(&contact.bytes()).unwrap();
    }
    let (other_handle, seed) = (Mutex::new(scene.second_handle()), scene.seed);
    let learns = Rule::on(op).call(1).runs(Arc::new(move || {
        let other_handle = other_handle.lock().unwrap();
        let account = other_handle.account(seed).unwrap();
        let (id, keys) = (account.account_id().unwrap(), account.keys().unwrap());
        other_handle
            .observe_received_own_list(&id, keys, &removal)
            .unwrap();
    }));
    let connector = Faulty::new(scene.mesh.clone(), FaultPlan::new([learns]));
    let clock = Arc::new(scene.clock.clone());
    let messenger = Messenger::new(connector, &scene.profile, clock).unwrap();
    messenger
        .fan_out_grants(&network(scene), &two_node_roles())
        .await
}

/// The node takes the message that is out when the device learns its removal, so it is the turn of
/// the next contact that meets it.
#[tokio::test]
async fn a_removal_learned_between_two_contacts_ends_the_run_with_its_error() {
    let mut scene = scene_with(&[SEED_B, SEED_C]);

    let run = told_while_the_removal_is_learned(&mut scene, Op::SendIntro).await;

    assert_eq!(scene.told().len(), 1, "the message that was out");
    assert_eq!(run, Err(SdkError::OwnDeviceRemoved));
}

/// The removal is no answer of the node, which would leave the contact for a later run.
#[tokio::test]
async fn a_removal_learned_while_the_message_dials_ends_the_run_with_its_error() {
    let mut scene = scene_with(&[SEED_B]);

    let run =
        told_while_the_removal_is_learned(&mut scene, Op::Connect(Connection::Outbound)).await;

    assert_eq!(scene.told(), Vec::new());
    assert_eq!(run, Err(SdkError::OwnDeviceRemoved));
}
