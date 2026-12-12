// SPDX-License-Identifier: AGPL-3.0-only
//! The node a grant of the device's mailbox names (the node this run reads it at, when it holds the
//! current version), on a real profile over a `SQLCipher` file with real registered records.

use pigeon_proto::identity_records::NetworkId;
use pigeon_store::own_mailboxes::{self, OwnMailbox};

use crate::grant_node::node_for_tests;
use crate::mailbox_vault::{MailboxVault as _, tests::mailbox};
use crate::profile::devices::own_observation::tests::Scene;
use crate::test_profile_net::address;

fn scene() -> Scene {
    let scene = Scene::new();
    scene.baseline();
    scene
}

/// Killer: a grant that names a node the mailbox is not registered at sends the
/// contact's writes to a node that refuses them.
#[test]
fn the_node_is_the_one_that_accepted_the_current_version() {
    let scene = scene();
    let own = mailbox(&scene);
    own_mailboxes::mark_registered(&scene.profile.database, &own, &address(1)).unwrap();
    scene.profile.note_reading_node(own.network(), &address(1));

    assert_eq!(
        scene.profile.own_grant_node(&own).unwrap(),
        Some(node_for_tests(1))
    );
}

/// A mailbox in a network no inbox was opened in during this run, as the scene's own mailbox is
/// not: nothing is noted for it.
fn fresh_mailbox(scene: &Scene) -> OwnMailbox {
    scene
        .profile
        .create(
            &crate::identifiers::NetworkId::from_proto(
                NetworkId::new(b"private".to_vec()).unwrap(),
            ),
            &scene.clock,
        )
        .unwrap()
}

/// Killer: a node that accepted the version in an earlier run is no node of this run; naming it
/// would send contacts to a node nobody reads.
#[test]
fn a_node_that_accepted_the_version_but_is_not_read_in_this_run_is_not_named() {
    let scene = scene();
    let fresh = fresh_mailbox(&scene);
    own_mailboxes::mark_registered(&scene.profile.database, &fresh, &address(1)).unwrap();

    assert_eq!(scene.profile.own_grant_node(&fresh).unwrap(), None);
}

/// Killer: a node noted for reading that never accepted the version is not named either.
#[test]
fn a_node_read_in_this_run_that_never_accepted_the_version_is_not_named() {
    let scene = scene();
    let fresh = fresh_mailbox(&scene);
    scene
        .profile
        .note_reading_node(fresh.network(), &address(3));

    assert_eq!(scene.profile.own_grant_node(&fresh).unwrap(), None);
}

/// A mailbox no node accepted at its version names none: no grant goes out for it. A mailbox
/// that was never registered has no record at all.
#[test]
fn a_mailbox_no_node_accepted_names_no_node() {
    let scene = scene();
    let fresh = fresh_mailbox(&scene);

    assert_eq!(scene.profile.own_grant_node(&fresh).unwrap(), None);
}

/// Killer: after a rotation the version of the old registration is not the
/// current one, so the old node is not named until it accepts the new version.
#[test]
fn a_node_that_holds_an_older_version_is_not_named() {
    let scene = scene();
    let before = mailbox(&scene);
    own_mailboxes::mark_registered(&scene.profile.database, &before, &address(1)).unwrap();
    scene
        .profile
        .note_reading_node(before.network(), &address(1));
    let rotated = scene.profile.rotate(&before, &scene.clock).unwrap();

    assert_eq!(scene.profile.own_grant_node(&rotated).unwrap(), None);

    own_mailboxes::mark_registered(&scene.profile.database, &rotated, &address(2)).unwrap();
    scene
        .profile
        .note_reading_node(rotated.network(), &address(2));
    assert_eq!(
        scene.profile.own_grant_node(&rotated).unwrap(),
        Some(node_for_tests(2))
    );
}

/// Killer: two nodes at the current version (the device moved between nodes) are not two
/// answers: the one this run reads is named, the other is not.
#[test]
fn two_nodes_at_the_current_version_name_the_one_this_run_reads() {
    let scene = scene();
    let own = mailbox(&scene);
    own_mailboxes::mark_registered(&scene.profile.database, &own, &address(1)).unwrap();
    own_mailboxes::mark_registered(&scene.profile.database, &own, &address(2)).unwrap();
    scene.profile.note_reading_node(own.network(), &address(2));

    assert_eq!(
        scene.profile.own_grant_node(&own).unwrap(),
        Some(node_for_tests(2))
    );
}

/// A registered node whose address is not canonical is not named, though it is the only one
/// that accepted the version.
#[test]
fn a_node_address_that_is_not_canonical_is_not_named() {
    let scene = scene();
    let fresh = fresh_mailbox(&scene);
    own_mailboxes::mark_registered(&scene.profile.database, &fresh, "node-a").unwrap();
    scene.profile.note_reading_node(fresh.network(), "node-a");

    assert_eq!(scene.profile.own_grant_node(&fresh).unwrap(), None);
}

/// The fact of row W10: the network is listed when the mailbox names a node.
#[test]
fn the_networks_of_the_gate_fact_hold_a_mailbox_that_names_a_node() {
    let scene = scene();
    let own = mailbox(&scene);
    own_mailboxes::mark_registered(&scene.profile.database, &own, &address(1)).unwrap();
    scene.profile.note_reading_node(own.network(), &address(1));

    assert_eq!(
        scene.profile.mailbox_node_networks(own.network()).unwrap(),
        vec![own.network().clone()]
    );
}

/// The negative twin: no node of this run, and a network with no mailbox, list nothing.
#[test]
fn the_networks_of_the_gate_fact_hold_nothing_without_a_node_or_a_mailbox() {
    let scene = scene();
    let fresh = fresh_mailbox(&scene);
    let elsewhere = NetworkId::new(b"elsewhere".to_vec()).unwrap();

    assert!(
        scene
            .profile
            .mailbox_node_networks(fresh.network())
            .unwrap()
            .is_empty(),
        "no node is noted in this run"
    );
    assert!(
        scene
            .profile
            .mailbox_node_networks(&elsewhere)
            .unwrap()
            .is_empty(),
        "no mailbox in the network"
    );
}
