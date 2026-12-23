// SPDX-License-Identifier: AGPL-3.0-only
//! Another address of the node that holds the mailbox (ADR 0021 section 2.3):
//! the node is its peer id, so nothing is registered and no key is retired, and
//! no grant names an address before a connection to it proved that id.

use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_store::own_mailboxes::OwnMailbox;

use super::{
    due_scene, outcomes,
    queue::{Queue, Run},
    scene::{NAMED_NODE, OWN_NODE, Scene},
};
use crate::{
    grant_node::node_of_address,
    identifiers::NetworkId as SdkNetworkId,
    mailbox_vault::RegisteredAt as _,
    messenger::{PendingStep, RoundOutcome},
    node_roles::NodeRoles,
    test_network::fixed_peer_id,
};

/// Another address of the node of [`OWN_NODE`].
pub(super) fn relay_of_own_node() -> String {
    format!("/dns4/relay.example/tcp/9/p2p/{}", fixed_peer_id(1))
}

/// The own mailbox at `address`, every class N request at the other node.
pub(super) fn roles_at(address: &str) -> NodeRoles {
    NodeRoles::choose(&[address.to_owned(), NAMED_NODE.to_owned()]).unwrap()
}

/// The version and the public write key of `mailbox`.
fn version_and_key(mailbox: &OwnMailbox) -> (u64, [u8; 33]) {
    let write_key = MailboxWriteKey::public_key(mailbox.write_key()).unwrap();
    (mailbox.registration_version(), write_key.serialize())
}

#[tokio::test]
async fn a_move_to_another_address_of_the_node_and_back_registers_nothing_and_keeps_the_key() {
    let scene = Scene::new(b"public", &[]);
    let messenger = scene.messenger();
    let network = SdkNetworkId::from_proto(scene.network.clone());
    let first = version_and_key(&scene.mailbox());
    let relay = relay_of_own_node();

    for (opens, address) in [OWN_NODE, &relay, OWN_NODE].into_iter().enumerate() {
        messenger
            .publish_inbox(&network, &roles_at(address))
            .await
            .unwrap();

        let mailbox = scene.mailbox();
        let node = node_of_address(address).unwrap();
        assert_eq!(scene.mesh.own_connections().len(), opens + 1);
        assert_eq!(scene.mesh.register_attempts().len(), 1, "{address}");
        assert_eq!(version_and_key(&mailbox), first);
        let recorded = scene.profile.address_at(&mailbox, address).unwrap();
        assert_eq!(recorded.as_ref(), Some(&node));
        let named = scene.profile.own_grant_node(&mailbox).unwrap();
        assert_eq!(named, Some(node));
    }
}

/// A due round whose new version the node at [`OWN_NODE`] holds, while its
/// messages are still to be sent, in a profile that was opened again.
async fn registered_round() -> Scene {
    let mut scene = due_scene();
    let refusing = Queue::refusing();
    let first = scene.run_with(&roles_at(OWN_NODE), &refusing).await;
    let messages = RoundOutcome::Pending(PendingStep::GrantMessages);
    assert_eq!(first.unwrap().rounds()[0].outcome(), messages);
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
    assert_eq!(scene.mesh.own_connections().len(), 1);
    scene.restart();
    scene
}

/// One run of the rotation with the own mailbox at the other address.
async fn run_at_the_relay(scene: &Scene) -> Run {
    let queue = Queue::default().logging_into(scene.mesh.clone());
    let report = scene
        .run_with(&roles_at(&relay_of_own_node()), &queue)
        .await;
    Run { report, queue }
}

#[tokio::test]
async fn a_round_at_another_address_of_the_node_dials_it_once_and_registers_nothing() {
    let scene = registered_round().await;
    let relay = relay_of_own_node();

    let run = run_at_the_relay(&scene).await;

    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed]);
    assert_eq!(scene.mesh.own_connections(), [OWN_NODE, &relay]);
    assert_eq!(scene.mesh.register_attempts().len(), 1);
    let recorded = scene.profile.address_at(&scene.mailbox(), &relay).unwrap();
    assert_eq!(recorded, Some(node_of_address(&relay).unwrap()));
    assert_eq!(run.queue.recipients().len(), 1);
}

#[tokio::test]
async fn no_grant_names_another_address_of_the_node_that_does_not_answer() {
    let scene = registered_round().await;
    scene.mesh.take_class_u_down();

    let run = run_at_the_relay(&scene).await;

    let waiting = RoundOutcome::Pending(PendingStep::Registration);
    assert_eq!(outcomes(&run), vec![waiting]);
    assert_eq!(run.queue.batches(), 0, "no message was made");
    let mailbox = scene.mailbox();
    assert_eq!(scene.profile.own_grant_node(&mailbox).unwrap(), None);
    let recorded = scene.profile.address_at(&mailbox, OWN_NODE).unwrap();
    assert_eq!(recorded, Some(node_of_address(OWN_NODE).unwrap()));
}
