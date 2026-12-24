// SPDX-License-Identifier: AGPL-3.0-only
//! The run that completes: every active device of every carried correspondent
//! gets its one message, the records go, and nobody else is asked.

use crate::identifiers::NetworkId as SdkNetworkId;
use pigeon_crypto::device::DeviceId;
use pigeon_proto::directory::RecordKind;

use super::{
    SEED_B, SEED_C, SEED_D, Scene, in_16_kib_bucket,
    mesh::Answer,
    run,
    scene::{NAMED_NODE, clock, one_node_roles, two_node_roles},
};
use crate::{error::SdkError, linking::InboxOutcome};

#[tokio::test]
async fn every_carried_correspondent_device_gets_exactly_one_grant_only_intro_and_no_put() {
    let scene = Scene::new(&[(SEED_B, 2), (SEED_C, 1)]);

    let report = run(&scene).await;

    let recipients = scene.mesh.intro_recipients();
    for correspondent in &scene.correspondents {
        for (device_id, _) in &correspondent.devices {
            let device = (correspondent.bytes(), device_id.get());
            assert_eq!(
                recipients
                    .iter()
                    .filter(|stored| **stored == device)
                    .count(),
                1,
                "one message per device, in its intro queue"
            );
            let blob = scene
                .mesh
                .intro_blob_for(correspondent.bytes(), device_id.get())
                .unwrap();
            assert!(in_16_kib_bucket(&blob));
            assert!(
                scene
                    .mesh
                    .stored_in(correspondent.mailbox(device_id.get()))
                    .is_empty(),
                "nothing in the mailbox of the carried grant"
            );
        }
    }
    assert_eq!(
        scene.mesh.all_put_attempts(),
        0,
        "no carried grant is put: no node is shown a mailbox id"
    );
    assert_eq!(report.sent(), 3);
    assert_eq!(report.completed(), 2);
    assert_eq!(report.pending(), 0);
    assert_eq!(scene.profile.pending_fanouts().unwrap().records.len(), 0);
}

#[tokio::test]
async fn the_correspondent_device_opens_the_message_as_a_control_message() {
    let scene = Scene::new(&[(SEED_B, 1)]);
    run(&scene).await;
    let correspondent = &scene.correspondents[0];
    let blob = scene.mesh.intro_blob_for(correspondent.bytes(), 1).unwrap();
    correspondent
        .profile
        .add_correspondent_crypto(&scene.account.account_id().unwrap())
        .unwrap();

    let handle = correspondent.profile.device_account().unwrap();
    let outcome = correspondent
        .profile
        .inbox(clock())
        .open_or_link(&handle, &blob)
        .await
        .unwrap();

    assert!(matches!(outcome, InboxOutcome::Control));
}

#[tokio::test]
async fn a_second_run_after_a_completed_one_asks_no_node_for_anything() {
    let scene = Scene::new(&[(SEED_B, 1)]);
    run(&scene).await;
    let asked = scene.mesh.asks().len();
    let connections = scene.mesh.node_connections();

    let report = run(&scene).await;

    assert_eq!(scene.mesh.asks().len(), asked);
    assert_eq!(scene.mesh.node_connections(), connections);
    assert_eq!(report.sent() + report.completed() + report.pending(), 0);
}

#[tokio::test]
async fn a_contact_that_is_not_a_carried_correspondent_gets_nothing() {
    let scene = Scene::new(&[(SEED_B, 1)]);
    // A stranger: served by the node, a contact of this device with a grant
    // held, but no accepted correspondent and no fan-out record.
    let stranger = scene.correspondent(SEED_D, 1, 9);
    let (doc, list) = (
        scene.mesh.record(stranger.bytes(), RecordKind::IdentityDoc),
        scene.mesh.record(stranger.bytes(), RecordKind::DeviceList),
    );
    scene
        .profile
        .accept_contact_crypto(&stranger.id(), &doc, &list)
        .unwrap();
    scene.hold_grant(&stranger, stranger.devices[0].0, &stranger.devices[0].1);

    run(&scene).await;

    assert_eq!(
        scene.mesh.asks_about(stranger.bytes()),
        0,
        "nothing was asked about the stranger"
    );
    assert_eq!(scene.mesh.put_attempts(stranger.mailbox(1)), 0);
    assert_eq!(
        scene.mesh.intro_recipients(),
        [(scene.correspondents[0].bytes(), 1)],
        "only the carried correspondent's device got the message"
    );
    assert_eq!(scene.mesh.all_put_attempts(), 0);
}

#[tokio::test]
async fn a_removed_device_sends_nothing_and_opens_no_connection() {
    let scene = Scene::new(&[(SEED_B, 1)]);
    scene.remove_this_device();

    let refused = scene
        .messenger()
        .fan_out_grants(
            &SdkNetworkId::from_proto(scene.network.clone()),
            &two_node_roles(),
        )
        .await;

    assert_eq!(refused.err(), Some(SdkError::OwnDeviceRemoved));
    assert_eq!(scene.mesh.node_connections(), 0);
    assert_eq!(scene.mesh.asks().len(), 0);
    assert_eq!(scene.profile.pending_fanouts().unwrap().records.len(), 1);
}

#[tokio::test]
async fn with_two_nodes_no_request_goes_to_the_class_u_node() {
    let scene = Scene::new(&[(SEED_B, 2), (SEED_C, 1)]);

    run(&scene).await;

    assert_eq!(scene.mesh.own_connections().len(), 0);
    assert!(
        scene
            .mesh
            .asks()
            .iter()
            .all(|(address, _)| address == NAMED_NODE)
    );
    assert!(scene.mesh.put_addresses().is_empty(), "no Put at any node");
    assert!(
        scene
            .mesh
            .intro_addresses()
            .iter()
            .all(|address| address == NAMED_NODE)
    );
    assert!(
        scene
            .mesh
            .node_connection_addresses()
            .iter()
            .all(|address| address == NAMED_NODE)
    );
}

#[tokio::test]
async fn a_correspondent_seen_for_the_first_time_is_an_unverified_contact() {
    let scene = Scene::new(&[(SEED_B, 1)]);
    let correspondent = &scene.correspondents[0];
    assert!(
        scene
            .profile
            .contact_crypto(&correspondent.id())
            .unwrap()
            .is_none()
    );

    run(&scene).await;

    assert!(
        scene
            .profile
            .contact_crypto(&correspondent.id())
            .unwrap()
            .is_some()
    );
    let trust = scene
        .profile
        .contact_trust_crypto(&correspondent.id())
        .unwrap();
    assert!(!trust.verified() && !trust.changed());
}

#[tokio::test]
async fn publishing_the_inbox_runs_the_fan_out_once_the_mailbox_is_open() {
    let scene = Scene::new(&[(SEED_B, 1)]);
    let messenger = scene.messenger();

    let receiver = messenger
        .publish_inbox(
            &SdkNetworkId::from_proto(scene.network.clone()),
            &one_node_roles(),
        )
        .await;

    assert!(receiver.is_ok());
    assert_eq!(
        scene.mesh.intro_recipients(),
        [(scene.correspondents[0].bytes(), 1)]
    );
    assert_eq!(scene.mesh.all_put_attempts(), 0);
    assert_eq!(scene.profile.pending_fanouts().unwrap().records.len(), 0);
}

#[tokio::test]
async fn publishing_the_inbox_returns_its_receiver_when_the_fan_out_fails() {
    let scene = Scene::new(&[(SEED_B, 1)]);
    scene.mesh.answer_intros([Answer::Dropped]);
    let messenger = scene.messenger();

    let receiver = messenger
        .publish_inbox(
            &SdkNetworkId::from_proto(scene.network.clone()),
            &one_node_roles(),
        )
        .await;

    assert!(receiver.is_ok(), "the fan-out never fails the publish");
    assert_eq!(scene.mesh.intro_attempts(), 1, "the one intro was tried");
    assert_eq!(scene.mesh.all_put_attempts(), 0);
    assert_eq!(scene.profile.pending_fanouts().unwrap().records.len(), 1);
}

#[tokio::test]
async fn the_first_sight_of_a_carried_account_records_every_active_device_of_its_list() {
    let mut scene = Scene::new(&[]);
    let correspondent = scene.correspondent(SEED_B, 2, 1);
    // A grant from device 1 only: no message, no bundle and no seal reaches
    // device 2, so only the first sight can have recorded it.
    scene.carry_with_grants(&correspondent, &[1]);
    scene.correspondents.push(correspondent);
    let correspondent = &scene.correspondents[0];

    run(&scene).await;

    let held = scene
        .profile
        .contact_crypto(&correspondent.id())
        .unwrap()
        .unwrap();
    for device_id in [1, 2] {
        let device = held
            .device_list_crypto()
            .active_device(DeviceId::new(device_id).unwrap())
            .unwrap();
        assert!(
            scene.profile.list_fetched_for_a_test(&device),
            "device {device_id} of the fetched list is recorded"
        );
    }
    assert_eq!(scene.mesh.bundle_fetches_of(correspondent.bytes(), 2), 0);
}
