// SPDX-License-Identifier: AGPL-3.0-only
//! The own write grants of a profile, as `Profile::send_linking` hands them to
//! the provisioning (spec section 3.8.7: the existing device's own grants are
//! entries whose sender is itself). A real profile on a `SQLCipher` file with a
//! real mailbox; nothing is a double. The send itself, with the node, is in
//! `tests/it/linking_from_profile.rs` of `pigeon-libp2p-client`.

mod refusals;

use crate::identifiers::DeviceAuthPublicKey as SdkDeviceAuthPublicKey;
use crate::identifiers::NetworkId as SdkNetworkId;

use crate::grant_node::node_for_tests;
use crate::linking::{GrantSender, SendError};
use crate::mailbox_vault::{MailboxVault as _, RegisteredAt as _, tests::mailbox};
use crate::profile::devices::own_observation::tests::Scene;
use crate::test_profile_net::address;

fn sender_of(scene: &Scene) -> GrantSender {
    GrantSender::of_device(
        &scene.account_id(),
        &SdkDeviceAuthPublicKey::from_crypto(scene.profile.signer().public_key().unwrap()),
    )
}

/// A profile that holds a mailbox in a network gives one grant for it,
/// under the sender the caller names; an empty list would send a new device
/// with no way to write to the mailboxes of its account.
#[test]
fn a_profile_with_one_mailbox_gives_one_own_grant_for_its_network_under_the_sender() {
    let scene = Scene::new();
    scene.baseline();
    let sender = GrantSender::of_device(
        &scene.account_id(),
        &SdkDeviceAuthPublicKey::from_crypto(scene.profile.signer().public_key().unwrap()),
    );

    let grants = scene.profile.own_write_grants(sender).unwrap();

    assert_eq!(grants.len(), 1);
    assert_eq!(
        grants[0].network_id(),
        SdkNetworkId::new(b"public".to_vec()).unwrap()
    );
    assert_eq!(grants[0].sender(), &sender);
    assert!(grants[0].received_grant().is_none(), "an own grant");
}

/// Killer: a node that accepted the same version in an earlier run is a second registration, not
/// a second answer: the bundle names the node this run reads the mailbox at, and linking is not
/// blocked.
#[test]
fn two_registered_nodes_do_not_block_linking_and_the_grant_names_the_node_of_this_run() {
    let scene = Scene::new();
    scene.baseline();
    let own = mailbox(&scene);
    scene.profile.mark_at(&own, &address(2)).unwrap();

    let grants = scene.profile.own_write_grants(sender_of(&scene)).unwrap();

    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].own_node(), Some(&node_for_tests(1)));
}

/// The positive twin: the device that now reads the mailbox at a second node carries a grant that
/// names that node, though the first one still holds the version.
#[test]
fn linking_at_a_second_node_carries_a_grant_naming_that_node() {
    let scene = Scene::new();
    scene.baseline();
    let own = mailbox(&scene);
    scene.profile.mark_at(&own, &address(2)).unwrap();
    scene.profile.note_reading_node(own.network(), &address(2));

    let grants = scene.profile.own_write_grants(sender_of(&scene)).unwrap();

    assert_eq!(grants[0].own_node(), Some(&node_for_tests(2)));
}

/// A node that holds only an older version is no node to name: the bundle is refused rather than
/// carry a grant a contact could not write with.
#[test]
fn a_reading_node_that_does_not_hold_the_current_version_blocks_the_bundle() {
    let scene = Scene::new();
    scene.baseline();
    let own = mailbox(&scene);
    scene.profile.rotate(&own, &scene.clock).unwrap();

    let refused = scene.profile.own_write_grants(sender_of(&scene));

    assert_eq!(refused.err(), Some(SendError::NoMailboxNode));
}
