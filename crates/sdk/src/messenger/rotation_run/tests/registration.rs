// SPDX-License-Identifier: AGPL-3.0-only
//! The registration of a round (spec section 4.5.7, "The steps are those of
//! blocking"; spec section 4.5.3; ADR 0021 sections 2.6 and 2.13; row W5): a new
//! write key, registration version + 1 submitted once to the class U node on a
//! class U connection, never on one that fetched a `DeviceList`.

use pigeon_crypto::mailbox_write_key::MailboxWriteKey;

use super::{
    AFTER_EVERY_DEADLINE, SEED_B, outcomes,
    queue::Queue,
    scene::{NAMED_NODE, OWN_NODE, Scene, one_node_roles},
};
use crate::mailbox_vault::MailboxVault as _;

/// A scene with one accepted correspondent and a round that is due.
fn due_scene() -> Scene {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    scene
}

#[tokio::test]
async fn the_rotation_registers_version_plus_one_with_a_new_write_key() {
    let scene = due_scene();
    let before = scene.mailbox();
    let write_key_before = MailboxWriteKey::public_key(before.write_key()).unwrap();

    scene.run().await.report.unwrap();

    let registrations = scene.mesh.registrations();
    assert_eq!(
        registrations.len(),
        1,
        "one registration for the one mailbox"
    );
    let record = registrations[0].1;
    assert_eq!(record.version(), before.registration_version() + 1);
    assert_ne!(
        record.write_public_key(),
        &write_key_before,
        "a new write key"
    );
    let after = scene.mailbox();
    assert_eq!(after.registration_version(), record.version());
    assert_eq!(
        &MailboxWriteKey::public_key(after.write_key()).unwrap(),
        record.write_public_key(),
        "the stored key is the registered one"
    );
    assert_eq!(
        scene.profile.registered_version(&after, OWN_NODE).unwrap(),
        Some(record.version()),
        "the acceptance is recorded for the node"
    );
}

#[tokio::test]
async fn the_registration_goes_to_the_class_u_node_and_no_device_list_request_goes_there() {
    let scene = due_scene();

    scene.run().await.report.unwrap();

    let registered_at: Vec<String> = scene
        .mesh
        .registrations()
        .into_iter()
        .map(|(address, _)| address)
        .collect();
    assert_eq!(registered_at, vec![OWN_NODE.to_owned()]);
    assert_eq!(scene.mesh.own_connections(), vec![OWN_NODE.to_owned()]);
    let asked = scene.mesh.directory_addresses();
    assert!(
        !asked.is_empty(),
        "the lists of the correspondents were read"
    );
    assert!(
        asked.iter().all(|address| address == NAMED_NODE),
        "every directory request went to the class N node: {asked:?}"
    );
}

#[tokio::test]
async fn with_one_reachable_node_the_registration_still_travels_on_a_class_u_connection() {
    let scene = due_scene();
    let queue = Queue::default().logging_into(scene.mesh.clone());

    let report = scene.run_with(&one_node_roles(), &queue).await.unwrap();

    assert_eq!(report.rounds().len(), 1);
    let registered_at: Vec<String> = scene
        .mesh
        .registrations()
        .into_iter()
        .map(|(address, _)| address)
        .collect();
    assert_eq!(registered_at, vec![NAMED_NODE.to_owned()]);
    assert_eq!(scene.mesh.own_connections(), vec![NAMED_NODE.to_owned()]);
    assert!(
        !scene.mesh.directory_connections().is_empty(),
        "the directory requests use a connection of their own"
    );
}

#[tokio::test]
async fn a_completed_round_is_not_rotated_again() {
    let scene = due_scene();
    scene.run().await.report.unwrap();
    assert_eq!(scene.mesh.registered_versions(), vec![2]);

    let again = scene.run().await;

    assert_eq!(outcomes(&again), Vec::new(), "nothing is due any more");
    assert_eq!(
        scene.mesh.registered_versions(),
        vec![2],
        "no second version"
    );
    assert_eq!(scene.mailbox().registration_version(), 2);
}
