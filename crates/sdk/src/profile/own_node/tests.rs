// SPDX-License-Identifier: AGPL-3.0-only
//! The node a grant of the device's mailbox names (the node this run reads it at, when it holds the
//! current version), on a real profile over a `SQLCipher` file with real registered records.

use pigeon_proto::identity_records::NetworkId;
use pigeon_store::own_mailboxes::OwnMailbox;

use crate::grant_node::{node_for_tests, node_of_address};
use crate::linking_code::check_node_address;
use crate::mailbox_vault::{MailboxVault as _, RegisteredAt as _, tests::mailbox};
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
    scene.profile.mark_at(&own, &address(1)).unwrap();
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
    scene.profile.mark_at(&fresh, &address(1)).unwrap();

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
    scene.profile.mark_at(&before, &address(1)).unwrap();
    scene
        .profile
        .note_reading_node(before.network(), &address(1));
    let rotated = scene.profile.rotate(&before, &scene.clock).unwrap();

    assert_eq!(scene.profile.own_grant_node(&rotated).unwrap(), None);

    scene.profile.mark_at(&rotated, &address(2)).unwrap();
    scene
        .profile
        .note_reading_node(rotated.network(), &address(2));
    assert_eq!(
        scene.profile.own_grant_node(&rotated).unwrap(),
        Some(node_for_tests(2))
    );
}

#[test]
fn a_node_noted_before_the_end_of_the_use_is_not_named_after_a_new_use() {
    let scene = scene();
    let before = fresh_mailbox(&scene);
    let network = crate::identifiers::NetworkId::from_proto(before.network().clone());
    scene.profile.mark_at(&before, &address(1)).unwrap();
    scene
        .profile
        .note_reading_node(before.network(), &address(1));
    let named = scene.profile.own_grant_node(&before).unwrap();
    assert_eq!(named, Some(node_for_tests(1)));

    scene.profile.end_network(&network, false).unwrap();
    scene
        .profile
        .use_network_again(&network, &scene.clock)
        .unwrap();

    let again = scene.profile.load(&network).unwrap().unwrap();
    assert_eq!(scene.profile.own_grant_node(&again).unwrap(), None);
}

/// Killer: two nodes at the current version (the device moved between nodes) are not two
/// answers: the one this run reads is named, the other is not.
#[test]
fn two_nodes_at_the_current_version_name_the_one_this_run_reads() {
    let scene = scene();
    let own = mailbox(&scene);
    scene.profile.mark_at(&own, &address(1)).unwrap();
    scene.profile.mark_at(&own, &address(2)).unwrap();
    scene.profile.note_reading_node(own.network(), &address(2));

    assert_eq!(
        scene.profile.own_grant_node(&own).unwrap(),
        Some(node_for_tests(2))
    );
}

/// An address that names no peer id names no node, though one accepted the version.
#[test]
fn a_node_address_that_is_not_canonical_is_not_named() {
    let scene = scene();
    let fresh = fresh_mailbox(&scene);
    scene.profile.mark_at(&fresh, &address(1)).unwrap();
    scene
        .profile
        .note_reading_node(fresh.network(), "/ip4/10.0.0.1/tcp/4001");

    assert_eq!(scene.profile.own_grant_node(&fresh).unwrap(), None);
}

/// The node of this run that accepted the version is named at the address it is read at, also
/// when the record still says another one.
#[test]
fn the_node_is_named_at_the_address_this_run_reads_it_at() {
    let scene = scene();
    let own = mailbox(&scene);
    let (_, peer_id) = check_node_address(&address(1)).unwrap();
    let relay = format!("/dns4/relay.example/tcp/9/p2p/{peer_id}");
    scene.profile.mark_at(&own, &address(1)).unwrap();
    scene.profile.note_reading_node(own.network(), &relay);

    assert_eq!(
        scene.profile.own_grant_node(&own).unwrap(),
        Some(node_of_address(&relay).unwrap())
    );
}

/// The fact of row W10: the network is listed when the mailbox names a node.
#[test]
fn the_networks_of_the_gate_fact_hold_a_mailbox_that_names_a_node() {
    let scene = scene();
    let own = mailbox(&scene);
    scene.profile.mark_at(&own, &address(1)).unwrap();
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

/// A mailbox is created before the first dial, so at the first version only the record of a node
/// proves an inbox; a rotation deletes that record, so past the first version the mailbox does.
#[test]
fn an_inbox_is_known_by_the_record_of_a_node_or_by_a_version_past_the_first() {
    let scene = scene();
    let registered = |mailbox: &OwnMailbox| {
        scene
            .profile
            .inbox_is_registered(mailbox.network())
            .unwrap()
    };
    let other = NetworkId::new(b"another".to_vec()).unwrap();
    assert!(!scene.profile.inbox_is_registered(&other).unwrap());
    let fresh = fresh_mailbox(&scene);
    assert!(!registered(&fresh), "a mailbox that no node accepted");

    scene.profile.mark_at(&fresh, &address(1)).unwrap();
    assert!(registered(&fresh));

    let rotated = scene.profile.rotate(&fresh, &scene.clock).unwrap();
    let left =
        pigeon_store::own_mailboxes::holds_registration(&scene.profile.database, rotated.network());
    assert_eq!(left, Ok(false), "the rotation deleted the record");
    assert!(registered(&rotated));
}
