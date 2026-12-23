// SPDX-License-Identifier: AGPL-3.0-only
//! The registration of a round (spec section 4.5.7, "The steps are those of
//! blocking"; spec section 4.5.3; ADR 0021 sections 2.6 and 2.13; row W5): a new
//! write key, registration version + 1 submitted once to the class U node on a
//! class U connection, never on one that fetched a `DeviceList`.

use std::time::Duration;

use pigeon_crypto::mailbox_write_key::MailboxWriteKey;

use super::{
    due_scene, outcomes,
    pacing::run_on,
    queue::Queue,
    scene::{NAMED_NODE, OWN_NODE, one_node_roles},
};
use crate::{
    mailbox_vault::MailboxVault as _,
    messenger::{PendingStep, RoundOutcome},
};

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

/// The node holds an older version of the mailbox, so it still takes the old
/// write key: only the current version counts as accepted. A rotation deletes
/// the records of its mailbox, so the older one is written after it, as by
/// another handle that read the mailbox before.
#[tokio::test]
async fn an_older_version_the_node_accepted_does_not_stand_for_the_new_one() {
    let scene = due_scene();
    let messenger = scene.messenger();
    let before = scene.mailbox();
    scene.mesh.take_class_u_down();
    let waiting = run_on(&scene, &messenger).await;
    assert_eq!(
        outcomes(&waiting),
        vec![RoundOutcome::Pending(PendingStep::Registration)]
    );
    scene.profile.mark_registered(&before, OWN_NODE).unwrap();
    let rotated = scene.mailbox();
    assert_eq!(rotated.registration_version(), 2);
    assert_eq!(
        scene
            .profile
            .registered_version(&rotated, OWN_NODE)
            .unwrap(),
        Some(1),
        "precondition: the record names the older version"
    );
    scene.mesh.bring_class_u_up();
    scene.advance(Duration::from_secs(60));

    let run = run_on(&scene, &messenger).await;

    assert_eq!(scene.mesh.registered_versions(), vec![2]);
    assert_eq!(scene.mesh.own_connections().len(), 2);
    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed]);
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
