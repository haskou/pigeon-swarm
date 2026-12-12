// SPDX-License-Identifier: AGPL-3.0-only
//! The write grant of an own mailbox and the load that turns a missing record
//! into a fault, on a real profile over a `SQLCipher` file with a real mailbox
//! (nothing is a double). The write key inside a grant has no reader outside
//! `pigeon-crypto`, so the senders' tests (`it/linking_*`, the grant-send
//! tests of `profile::devices::grants`) prove that it is the key the mailbox
//! holds; here a grant is checked by its three public parts.

use pigeon_proto::identity_records::NetworkId;
use pigeon_store::error::{MailboxError, StoreError};

use super::{OwnMailboxGrant as _, load_own_mailbox_or_fault};
use crate::grant_node::node_for_tests;
use crate::mailbox_vault::{MailboxVault as _, tests::mailbox};
use crate::profile::devices::own_observation::tests::Scene;

fn public() -> NetworkId {
    NetworkId::new(b"public".to_vec()).unwrap()
}

/// A scene whose profile holds its mailbox in `public`, as every send starts.
fn scene() -> Scene {
    let scene = Scene::new();
    scene.baseline();
    scene
}

/// Killer: a grant built from another network, another mailbox or another
/// version than the mailbox gives would reach a contact for the wrong place.
#[test]
fn the_grant_of_a_mailbox_names_its_network_its_id_and_its_version() {
    let scene = scene();
    let own = mailbox(&scene);

    let grant = own.write_grant(node_for_tests(1));

    assert_eq!(grant.network_id(), &public());
    assert_eq!(grant.mailbox_id(), &own.mailbox_id());
    assert_eq!(grant.registration_version(), own.registration_version());
    assert_eq!(grant.node(), &node_for_tests(1));
}

/// Killer: a grant that holds a constant version, not the mailbox's, is
/// refused by the node after the first rotation. The rotated mailbox has the
/// next version and the same id.
#[test]
fn the_grant_of_a_rotated_mailbox_carries_the_new_version() {
    let scene = scene();
    let before = mailbox(&scene);
    let rotated = scene.profile.rotate(&before, &scene.clock).unwrap();
    assert_eq!(
        rotated.registration_version(),
        before.registration_version() + 1
    );

    let grant = rotated.write_grant(node_for_tests(1));

    assert_eq!(
        grant.registration_version(),
        before.registration_version() + 1
    );
    assert_eq!(grant.mailbox_id(), &before.mailbox_id());
}

/// The positive twin of the fault: a network the profile holds a mailbox in
/// loads that mailbox.
#[test]
fn the_load_returns_the_mailbox_of_a_network_the_profile_holds() {
    let scene = scene();

    let loaded = load_own_mailbox_or_fault(&scene.profile, &public()).unwrap();

    assert_eq!(loaded.network(), &public());
    assert_eq!(loaded.mailbox_id(), mailbox(&scene).mailbox_id());
}

/// Killer: a missing record must be the fault `OwnMailboxChanged`, never an
/// empty answer that leaves a mailbox out of a grant list or a refusal that
/// reads as a reason a grant may not go.
#[test]
fn the_load_of_a_network_with_no_record_is_the_own_mailbox_changed_fault() {
    let scene = scene();
    let other = NetworkId::new(b"no-such-network".to_vec()).unwrap();

    let error = load_own_mailbox_or_fault(&scene.profile, &other).err();

    assert!(matches!(
        error,
        Some(StoreError::Mailbox(MailboxError::OwnMailboxChanged))
    ));
}
