// SPDX-License-Identifier: AGPL-3.0-only
//! The target this device makes of a held contact (`Messenger::target_of_contact`, ADR 0021
//! section 2.16.1): a send, an accept, a send behind a queued `Put` copy, a resend and the
//! acknowledgement of a text all `Put` at the node the held grant names and at no other, so no
//! node is shown the contact's mailbox id with a write proof unless the contact's grant named it.
//! Alice's roles are split (her mailbox at node 5, her directory at node 2); the node of the
//! scene serves Bob's records; Alice holds Bob's grant. The node is the mesh double; the keys,
//! sessions and records are real.

use std::time::Duration;

use pigeon_core::outbox::state::{DeliveryState as CoreState, FailureReason};
use pigeon_crypto::error::RecordError;

use super::{
    history::{OneNode, node_of},
    outbox::smallest_device_cap,
    outbox_paths::{keep_grant_at, keep_grant_of, plant_mailbox_copy},
    outbox_resend::{StepClock, card_at, node_address, refusal, scene},
    *,
};
use crate::{
    MessagingTarget, Messenger, NodeRoles, Receiver, TargetProvenance,
    error::{RecordCause, TransportError},
    handle::{Handle, HandleLimits, OutgoingText},
    identifiers::AccountId as SdkAccountId,
    linking::test_support::ScriptedNode,
    messenger::Delivery,
    port::{LinkingConnector, NodeConnector},
    test_network::fixed_peer_id,
    test_support::{JoinedHandle, mesh::Mesh},
};

mod kept_nodes;

/// The node of Alice's own mailbox (class U) in the split roles.
const ALICE_MAILBOX_NODE: u8 = 5;

/// Alice's roles: her own mailbox at node 5, her directory and intro queue at node 2.
fn split_roles() -> NodeRoles {
    NodeRoles::choose(&[node_address(ALICE_MAILBOX_NODE), node_address(2)]).unwrap()
}

/// The mailbox of the grant [`keep_grant_of`] keeps.
const BOB_MAILBOX: [u8; 32] = [7; 32];

/// Alice sends a text to Bob by a card he issued while the node times out the `Put`: the text
/// stays queued as a copy for the mailbox of his grant. Returns the id of the copy.
async fn a_text_waiting_for_a_put<'profile>(
    messenger: &Messenger<'profile, OneNode>,
    inbox: &mut Receiver<
        'profile,
        <OneNode as NodeConnector>::Own,
        <OneNode as NodeConnector>::Outbound,
    >,
    bob: &Party,
    network: &SdkNetworkId,
    mesh: &Mesh,
) -> pigeon_core::outbox::MessageId {
    mesh.answer_puts([Err(TransportError::TimedOut)]);
    let sent = messenger
        .send(inbox, &card_at(bob, 1), network, b"waits for a put")
        .await
        .unwrap();
    assert!(
        matches!(sent.devices(), [(_, Delivery::Queued)]),
        "{sent:?}"
    );
    sent.copies()[0].id.to_core()
}

#[tokio::test]
async fn a_synthesized_target_puts_at_the_node_the_held_grant_names() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger
        .confirm_senders(&crate::NetworkId::public(), &card_at(&bob, 2))
        .await
        .unwrap();
    keep_grant_of(&alice, &bob);
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();
    assert_eq!(target.provenance(), TargetProvenance::Synthesized);

    let sent = messenger
        .send(&mut inbox, &target, &network, b"to bob")
        .await
        .unwrap();

    assert!(matches!(sent.devices(), [(_, Delivery::Put)]), "{sent:?}");
    assert_eq!(mesh.put_attempts(BOB_MAILBOX), 1);
    assert_eq!(
        mesh.put_addresses(),
        [node_address(1)],
        "the node of the grant"
    );
    assert_eq!(mesh.intro_attempts(), 0, "no intro: the grant is held");

    // Killer: a card Bob issued that names another node first does not move the `Put`; the
    // grant names the node, no card does.
    let by_card = messenger
        .send(&mut inbox, &card_at(&bob, 3), &network, b"by card")
        .await
        .unwrap();
    assert!(
        matches!(by_card.devices(), [(_, Delivery::Put)]),
        "{by_card:?}"
    );
    assert_eq!(
        mesh.put_addresses(),
        [node_address(1), node_address(1)],
        "the card's node was never sent the mailbox id"
    );
}

#[tokio::test]
async fn accept_through_a_synthesized_target_puts_at_the_node_the_held_grant_names() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger
        .confirm_senders(&crate::NetworkId::public(), &card_at(&bob, 2))
        .await
        .unwrap();
    keep_grant_of(&alice, &bob);
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();

    let accepted = messenger
        .accept(&mut inbox, &target, &network)
        .await
        .unwrap()
        .into_reply()
        .unwrap();

    assert!(
        matches!(accepted.devices(), [(_, Delivery::Put)]),
        "{accepted:?}"
    );
    assert_eq!(mesh.put_addresses(), [node_address(1)]);
    assert_eq!(mesh.intro_attempts(), 0);
}

#[tokio::test]
async fn without_a_held_grant_a_synthesized_target_takes_the_intro_queue_and_puts_nothing() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger
        .confirm_senders(&crate::NetworkId::public(), &card_at(&bob, 2))
        .await
        .unwrap();
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();

    let sent = messenger
        .send(&mut inbox, &target, &network, b"to bob")
        .await
        .unwrap();

    assert!(matches!(sent.devices(), [(_, Delivery::Intro)]), "{sent:?}");
    assert_eq!(mesh.all_put_attempts(), 0, "no grant, no mailbox id sent");
    assert_eq!(mesh.intro_addresses(), [node_address(2)]);
}

#[tokio::test]
async fn the_target_of_an_unsplit_contact_names_the_nodes_of_its_own_card() {
    let (alice, mut bob, node) = scene(false).await;
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let roles = NodeRoles::choose(&[node_address(2)]).unwrap();
    messenger
        .confirm_senders(&crate::NetworkId::public(), &card_at(&bob, 2))
        .await
        .unwrap();
    let bob_node = node_of(&mut bob);
    let bob_messenger = Messenger::new(bob_node, &bob.profile, clock()).unwrap();
    let own_card = bob_messenger
        .contact_card(&crate::NetworkId::public(), &roles)
        .await
        .unwrap();

    let target = messenger
        .target_of_contact(&SdkAccountId::from_crypto(bob.account_id()), &roles)
        .unwrap();

    assert_eq!(target.card().encode(), own_card.encode());
    assert_eq!(target.account_bytes(), bob.account_id().as_bytes());
}

#[tokio::test]
async fn the_target_of_an_account_that_is_no_contact_is_refused_with_no_dial() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let roles = split_roles();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());

    let refused = messenger.target_of_contact(&bob_id, &roles);

    assert!(
        matches!(refused, Err(SdkError::ProfileNotAContact)),
        "{refused:?}"
    );
    assert_eq!(mesh.connections(), 0, "no node was dialled");
    assert_eq!(mesh.directory_addresses(), Vec::<String>::new());
    assert_eq!(mesh.intro_attempts(), 0);

    // Control: once Bob is held, the target names his stored account.
    messenger
        .confirm_senders(&crate::NetworkId::public(), &card_at(&bob, 2))
        .await
        .unwrap();
    let held = messenger.target_of_contact(&bob_id, &roles).unwrap();
    assert_eq!(held.account_bytes(), bob.account_id().as_bytes());
    assert_eq!(held.provenance(), TargetProvenance::Synthesized);
    assert_eq!(
        held.card().node_addresses().collect::<Vec<_>>(),
        [node_address(2).as_str()],
        "it names Alice's directory node, never her own mailbox node"
    );
}

#[tokio::test]
async fn a_synthesized_target_whose_node_serves_another_account_seals_nothing() {
    let (alice, bob, node) = scene(false).await;
    let mut carol = party("carol", 3).await;
    let mesh = node.mesh.clone();
    let directory = std::sync::Arc::clone(&node.directory);
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger
        .confirm_senders(&crate::NetworkId::public(), &card_at(&bob, 2))
        .await
        .unwrap();
    keep_grant_of(&alice, &bob);
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();
    // The node now serves Carol's records whatever account it is asked about.
    let carols = node_of(&mut carol);
    std::mem::swap(
        &mut *directory.lock().unwrap(),
        &mut *carols.directory.lock().unwrap(),
    );

    let sent = messenger
        .send(&mut inbox, &target, &network, b"to bob")
        .await;

    assert!(
        matches!(
            sent,
            Err(SdkError::PeerRecord(RecordCause(RecordError::WrongAccount)))
        ),
        "{sent:?}"
    );
    assert_eq!(mesh.all_put_attempts(), 0);
    assert_eq!(mesh.intro_attempts(), 0);
    assert!(
        alice
            .profile
            .queue_head(
                &SessionRecordAddress::of(&bob.remote()).unwrap(),
                &OwnMailboxes::unread(b"public")
            )
            .unwrap()
            .is_none(),
        "no copy was queued"
    );
    assert!(
        alice
            .profile
            .history_page(&bob.account_id(), None, 10)
            .unwrap()
            .messages()
            .is_empty(),
        "no history row"
    );
}

#[tokio::test]
async fn a_send_behind_a_queued_put_copy_through_a_synthesized_target_puts_after_it() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger
        .confirm_senders(&crate::NetworkId::public(), &card_at(&bob, 2))
        .await
        .unwrap();
    keep_grant_of(&alice, &bob);
    let ahead = a_text_waiting_for_a_put(&messenger, &mut inbox, &bob, &network, &mesh).await;
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();

    let behind = messenger
        .send(&mut inbox, &target, &network, b"behind")
        .await
        .unwrap();

    assert!(
        matches!(behind.devices(), [(_, Delivery::Put)]),
        "{behind:?}"
    );
    assert_eq!(
        mesh.put_addresses(),
        [node_address(1), node_address(1), node_address(1)],
        "the timed-out attempt, the copy ahead and the new one, all at the node of the grant"
    );
    assert!(matches!(
        state_of(&alice, &bob, &ahead),
        Some(CoreState::AwaitingAck(_))
    ));
    assert_eq!(mesh.intro_attempts(), 0);
}

#[tokio::test]
async fn a_resend_through_a_synthesized_target_puts_the_copy_at_the_node_of_the_grant() {
    let step = StepClock::new();
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, step.clone()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger
        .confirm_senders(&crate::NetworkId::public(), &card_at(&bob, 2))
        .await
        .unwrap();
    keep_grant_of(&alice, &bob);
    a_text_waiting_for_a_put(&messenger, &mut inbox, &bob, &network, &mesh).await;
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();

    step.pass(Duration::from_hours(1));
    let report = messenger
        .resend_queued(&mut inbox, &bob_id, &target, &network)
        .await
        .unwrap();

    assert_eq!(
        (report.sent(), report.still_queued(), report.failed()),
        (1, 0, 0),
        "{report:?}"
    );
    assert_eq!(mesh.put_addresses(), [node_address(1), node_address(1)]);
    assert_eq!(mesh.intro_attempts(), 0);
}

/// The state of copy `id` queued for Bob's device, as Alice's outbox holds it.
fn state_of(alice: &Party, bob: &Party, id: &pigeon_core::outbox::MessageId) -> Option<CoreState> {
    alice
        .profile
        .queue_state(&SessionRecordAddress::of(&bob.remote()).unwrap(), id)
        .unwrap()
}

/// The acknowledgement a received text made due is a control `Put` copy for the mailbox of the
/// grant held: a made target sends it at the node of that grant, ahead of the next text.
#[tokio::test]
async fn an_acknowledgement_is_put_at_the_node_of_the_grant_through_a_synthesized_target() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger
        .confirm_senders(&crate::NetworkId::public(), &card_at(&bob, 2))
        .await
        .unwrap();
    keep_grant_of(&alice, &bob);
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();
    let first = messenger
        .send(&mut inbox, &target, &network, b"first")
        .await
        .unwrap();
    assert!(matches!(first.devices(), [(_, Delivery::Put)]), "{first:?}");
    let ack = plant_mailbox_copy(&alice, &bob);

    let second = messenger
        .send(&mut inbox, &target, &network, b"second")
        .await
        .unwrap();

    assert!(
        matches!(second.devices(), [(_, Delivery::Put)]),
        "{second:?}"
    );
    assert_eq!(
        mesh.put_addresses(),
        [node_address(1), node_address(1), node_address(1)],
        "the first text, the acknowledgement and the second text, at the node of the grant"
    );
    assert_eq!(state_of(&alice, &bob, &ack.id), Some(CoreState::Sent));
    assert_eq!(mesh.intro_attempts(), 0);
}

/// Killer: the node of a queued `Put` copy is read from the grant at every attempt. After the
/// contact moved its mailbox (a grant of a higher version naming another node), the
/// acknowledgement and the next text go there, and nothing goes to the old node.
#[tokio::test]
async fn a_queued_acknowledgement_moves_with_the_node_of_a_newer_grant() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger
        .confirm_senders(&crate::NetworkId::public(), &card_at(&bob, 2))
        .await
        .unwrap();
    keep_grant_of(&alice, &bob);
    let ack = plant_mailbox_copy(&alice, &bob);
    keep_grant_at(&alice, &bob, 2, 2);
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();

    let sent = messenger
        .send(&mut inbox, &target, &network, b"after the move")
        .await
        .unwrap();

    assert!(matches!(sent.devices(), [(_, Delivery::Put)]), "{sent:?}");
    assert_eq!(
        mesh.put_addresses(),
        [node_address(2), node_address(2)],
        "the acknowledgement and the text went to the node of the newer grant"
    );
    assert_eq!(state_of(&alice, &bob, &ack.id), Some(CoreState::Sent));
}

#[tokio::test]
async fn a_send_behind_a_text_and_an_acknowledgement_through_a_synthesized_target_goes_in_order() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger
        .confirm_senders(&crate::NetworkId::public(), &card_at(&bob, 2))
        .await
        .unwrap();
    keep_grant_of(&alice, &bob);
    let first = a_text_waiting_for_a_put(&messenger, &mut inbox, &bob, &network, &mesh).await;
    let ack = plant_mailbox_copy(&alice, &bob);
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();

    let second = messenger
        .send(&mut inbox, &target, &network, b"second")
        .await
        .unwrap();

    assert!(
        matches!(second.devices(), [(_, Delivery::Put)]),
        "{second:?}"
    );
    assert_eq!(
        mesh.all_put_attempts(),
        4,
        "timed out, text, acknowledgement, new text"
    );
    assert!(matches!(
        state_of(&alice, &bob, &first),
        Some(CoreState::AwaitingAck(_))
    ));
    assert_eq!(state_of(&alice, &bob, &ack.id), Some(CoreState::Sent));
    assert!(matches!(
        state_of(&alice, &bob, &second.copies()[0].id.to_core()),
        Some(CoreState::AwaitingAck(_))
    ));
}

/// Killer: a `Put` is class N traffic with the clear sender header, so a grant that names the
/// node of Alice's own mailbox (class U) is not used while her roles are split: the send takes
/// the intro queue at her class N node and no mailbox id reaches the node that serves her reads.
#[tokio::test]
async fn a_grant_that_names_the_own_class_u_node_takes_the_intro_route_and_puts_nothing() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger
        .confirm_senders(&crate::NetworkId::public(), &card_at(&bob, 2))
        .await
        .unwrap();
    keep_grant_at(&alice, &bob, ALICE_MAILBOX_NODE, 1);
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();

    let sent = messenger
        .send(&mut inbox, &target, &network, b"to bob")
        .await
        .unwrap();

    assert!(matches!(sent.devices(), [(_, Delivery::Intro)]), "{sent:?}");
    assert_eq!(
        mesh.all_put_attempts(),
        0,
        "no mailbox id sent to the class U node"
    );
    assert_eq!(mesh.intro_addresses(), [node_address(2)]);
}

/// The positive twin: with one reachable node the roles are not split, the own node is the node
/// of the intro queue too, and the grant that names it is used.
#[tokio::test]
async fn with_unsplit_roles_a_grant_that_names_the_own_node_is_put_there() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = NodeRoles::choose(&[node_address(ALICE_MAILBOX_NODE)]).unwrap();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger
        .confirm_senders(
            &crate::NetworkId::public(),
            &card_at(&bob, ALICE_MAILBOX_NODE),
        )
        .await
        .unwrap();
    keep_grant_at(&alice, &bob, ALICE_MAILBOX_NODE, 1);
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();

    let sent = messenger
        .send(&mut inbox, &target, &network, b"to bob")
        .await
        .unwrap();

    assert!(matches!(sent.devices(), [(_, Delivery::Put)]), "{sent:?}");
    assert_eq!(mesh.put_addresses(), [node_address(ALICE_MAILBOX_NODE)]);
}

/// Killer: a queued text `Put` copy whose grant came to name the own class U node goes once
/// through the intro queue, under the same message id, instead of holding the queue for ever.
#[tokio::test]
async fn a_queued_text_put_copy_whose_grant_names_the_own_class_u_node_goes_by_the_intro_queue() {
    let step = StepClock::new();
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, step.clone()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger
        .confirm_senders(&crate::NetworkId::public(), &card_at(&bob, 2))
        .await
        .unwrap();
    keep_grant_of(&alice, &bob);
    let waiting = a_text_waiting_for_a_put(&messenger, &mut inbox, &bob, &network, &mesh).await;
    keep_grant_at(&alice, &bob, ALICE_MAILBOX_NODE, 2);
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();

    step.pass(Duration::from_hours(1));
    let report = messenger
        .resend_queued(&mut inbox, &bob_id, &target, &network)
        .await
        .unwrap();

    assert_eq!(
        (report.sent(), report.still_queued(), report.failed()),
        (1, 0, 0),
        "{report:?}"
    );
    assert_eq!(
        mesh.all_put_attempts(),
        1,
        "only the first, timed-out attempt"
    );
    assert_eq!(mesh.intro_addresses(), [node_address(2)]);
    assert!(
        matches!(
            state_of(&alice, &bob, &waiting),
            Some(CoreState::AwaitingAck(_))
        ),
        "the text kept its id and awaits its acknowledgement"
    );
}

/// Killer: an acknowledgement owed to a contact whose grant names the own class U node is not
/// queued (nothing could send it): it stays owed, and the next text goes by the intro queue.
#[tokio::test]
async fn an_acknowledgement_owed_under_a_withheld_grant_is_not_queued_and_holds_no_send() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger
        .confirm_senders(&crate::NetworkId::public(), &card_at(&bob, 2))
        .await
        .unwrap();
    keep_grant_at(&alice, &bob, ALICE_MAILBOX_NODE, 1);
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();
    let first = messenger
        .send(&mut inbox, &target, &network, b"first")
        .await
        .unwrap();
    assert!(
        matches!(first.devices(), [(_, Delivery::Intro)]),
        "{first:?}"
    );
    alice.profile.plant_owed_id_for_a_test(
        &bob.account_id(),
        &pigeon_core::outbox::MessageId::from_bytes([3; 16]),
        bob.remote().device_id(),
    );

    let second = messenger
        .send(&mut inbox, &target, &network, b"second")
        .await
        .unwrap();

    assert!(
        matches!(second.devices(), [(_, Delivery::Intro)]),
        "{second:?}"
    );
    assert_eq!(
        mesh.all_put_attempts(),
        0,
        "no acknowledgement and no text by Put"
    );
    assert_eq!(alice.profile.owed_acks(None).len(), 1, "it stays owed");
}

/// The twin: with a grant that names another node the same owed acknowledgement is queued and
/// put there, ahead of the text.
#[tokio::test]
async fn an_acknowledgement_owed_under_a_usable_grant_is_queued_and_put() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger
        .confirm_senders(&crate::NetworkId::public(), &card_at(&bob, 2))
        .await
        .unwrap();
    keep_grant_of(&alice, &bob);
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();
    messenger
        .send(&mut inbox, &target, &network, b"first")
        .await
        .unwrap();
    alice.profile.plant_owed_id_for_a_test(
        &bob.account_id(),
        &pigeon_core::outbox::MessageId::from_bytes([3; 16]),
        bob.remote().device_id(),
    );

    messenger
        .send(&mut inbox, &target, &network, b"second")
        .await
        .unwrap();

    assert_eq!(
        mesh.all_put_attempts(),
        3,
        "first text, acknowledgement, second text"
    );
    assert!(
        alice.profile.owed_acks(None).is_empty(),
        "the copy settled it"
    );
}

/// Killer: a control `Put` copy queued before the grant came to name the own class U node ends
/// as `Failed(Unreachable)` before the room check of the next send, so it neither holds the queue
/// nor fills the room of a text; the text goes by the intro queue.
#[tokio::test]
async fn a_queued_acknowledgement_whose_grant_names_the_own_class_u_node_ends_and_holds_no_send() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger
        .confirm_senders(&crate::NetworkId::public(), &card_at(&bob, 2))
        .await
        .unwrap();
    keep_grant_of(&alice, &bob);
    let ack = plant_mailbox_copy(&alice, &bob);
    keep_grant_at(&alice, &bob, ALICE_MAILBOX_NODE, 2);
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();

    let sent = messenger
        .send(&mut inbox, &target, &network, b"after the ack")
        .await
        .unwrap();

    assert!(matches!(sent.devices(), [(_, Delivery::Intro)]), "{sent:?}");
    assert_eq!(
        state_of(&alice, &bob, &ack.id),
        Some(CoreState::Failed(FailureReason::Unreachable))
    );
    assert_eq!(mesh.all_put_attempts(), 0);
}

/// Killer: a send behind a text `Put` copy that waits, when the grant came to name the own class
/// U node, is delivered by the intro queue: the head copy is sent again by the intro queue first,
/// then the new text, and nothing is `Put`.
#[tokio::test]
async fn a_send_behind_a_text_put_copy_whose_grant_names_the_own_class_u_node_is_delivered_by_intro()
 {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger
        .confirm_senders(&crate::NetworkId::public(), &card_at(&bob, 2))
        .await
        .unwrap();
    keep_grant_of(&alice, &bob);
    let ahead = a_text_waiting_for_a_put(&messenger, &mut inbox, &bob, &network, &mesh).await;
    keep_grant_at(&alice, &bob, ALICE_MAILBOX_NODE, 2);
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();

    let behind = messenger
        .send(&mut inbox, &target, &network, b"behind")
        .await
        .unwrap();

    assert!(
        matches!(behind.devices(), [(_, Delivery::Intro)]),
        "{behind:?}"
    );
    assert_eq!(mesh.all_put_attempts(), 1, "only the timed-out attempt");
    assert_eq!(
        mesh.intro_addresses(),
        [node_address(2), node_address(2)],
        "the copy ahead and the new text"
    );
    assert!(matches!(
        state_of(&alice, &bob, &ahead),
        Some(CoreState::AwaitingAck(_))
    ));
}

/// Pins the residual of a node move (ADR 0021 section 2.16.1, item 2): Bob moved to node 4 and
/// his card names it, but Alice holds the grant that names his old node 1, which still holds the
/// version. The `Put` is taken there and nothing reaches node 4. The replication of registrations
/// and message blobs between swarm nodes, which closes the residual, changes this test.
#[tokio::test]
async fn a_put_to_an_old_node_that_still_holds_the_version_is_taken_and_nothing_reaches_the_new_node()
 {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    messenger
        .confirm_senders(&crate::NetworkId::public(), &card_at(&bob, 2))
        .await
        .unwrap();
    keep_grant_of(&alice, &bob);

    let sent = messenger
        .send(&mut inbox, &card_at(&bob, 4), &network, b"to the new node")
        .await
        .unwrap();

    assert!(matches!(sent.devices(), [(_, Delivery::Put)]), "{sent:?}");
    assert_eq!(
        mesh.put_addresses(),
        [node_address(1)],
        "the node of the grant"
    );
    assert!(
        !mesh.put_addresses().contains(&node_address(4)),
        "nothing reaches the mailbox at the new node"
    );
    assert!(matches!(
        state_of(&alice, &bob, &sent.copies()[0].id.to_core()),
        Some(CoreState::AwaitingAck(_))
    ));
    assert_eq!(mesh.intro_attempts(), 0, "no intro: the node took it");
}

#[test]
fn a_card_is_a_peer_issued_target_of_the_same_account_and_nodes() {
    let account = pigeon_crypto::mothers::account_keys_b()
        .unwrap()
        .account_id()
        .to_owned();
    let card =
        crate::ContactCard::new_crypto(&account, &[node_address(1), node_address(2)]).unwrap();

    for target in [
        MessagingTarget::from(&card),
        MessagingTarget::from(card.clone()),
        crate::AsMessagingTarget::messaging_target(&card),
    ] {
        assert_eq!(target.provenance(), TargetProvenance::PeerIssued);
        assert_eq!(target.card(), &card);
        assert_eq!(target.account_bytes(), card.account_bytes());
    }
    let synthesized = MessagingTarget::synthesized(&account, &node_address(2)).unwrap();
    assert_eq!(
        crate::AsMessagingTarget::messaging_target(&synthesized),
        synthesized,
        "a target stands for itself"
    );
    assert_eq!(synthesized.provenance(), TargetProvenance::Synthesized);
}

/// The node of the scene reaches no linking node: the handle below links nothing.
impl LinkingConnector for history::OneNode {
    type Node = ScriptedNode;

    fn connect_linking(
        &self,
        _network: &crate::NetworkId,
        _address: &str,
    ) -> impl std::future::Future<Output = Result<ScriptedNode, TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }
}

/// The owned handle over the profile file of `alice`, which she keeps open too, and `node`.
pub(super) async fn handle_of(alice: &Party, node: OneNode) -> JoinedHandle {
    let path = alice.directory.path().join("profile.db");
    let seed = alice.seed.clone();
    let open = move || {
        Profile::sharing_the_file(|| Profile::open_or_create(&path, PASSWORD.as_bytes(), &seed))
    };
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    runtime.enable_all();
    JoinedHandle::new(
        Handle::spawn_on(runtime, HandleLimits::default(), clock(), node, open)
            .await
            .unwrap(),
    )
}

/// The owned handle hands the target it made to the messenger as made: a send and an accept
/// through the handle `Put` at the node of Bob's grant, though Alice's directory node is another
/// one, and a card Bob issued that names a third node does not move the `Put`.
#[tokio::test]
async fn through_the_handle_a_synthesized_target_puts_at_the_node_of_the_grant() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let handle = handle_of(&alice, node).await;
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let receiver = handle.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    handle
        .confirm_senders(&crate::NetworkId::public(), &card_at(&bob, 2))
        .await
        .unwrap();
    keep_grant_of(&alice, &bob);
    let target = handle.target_of_contact(&bob_id, &roles).await.unwrap();
    let text = |bytes: &[u8]| OutgoingText::new(bytes.to_vec()).unwrap();

    let sent = handle
        .send(receiver, &target, &network, text(b"to bob"))
        .await
        .unwrap();
    let accepted = handle
        .accept(receiver, &target, &network)
        .await
        .unwrap()
        .into_reply()
        .unwrap();
    let by_card = handle
        .send(receiver, &card_at(&bob, 3), &network, text(b"by card"))
        .await
        .unwrap();

    for delivered in [&sent, &accepted, &by_card] {
        assert!(
            matches!(delivered.devices(), [(_, Delivery::Put)]),
            "{delivered:?}"
        );
    }
    assert_eq!(mesh.put_attempts(BOB_MAILBOX), 3);
    assert_eq!(
        mesh.put_addresses(),
        [node_address(1), node_address(1), node_address(1)],
        "every `Put` went to the node of the grant"
    );
    assert_eq!(mesh.intro_attempts(), 0);
    handle.close().await.unwrap();
}

/// Killer: a withheld text `Put` copy that the intro queue does not take now stays queued and is
/// counted as still queued: the flush stops at it, its address waits, and nothing is `Put`.
#[tokio::test]
async fn a_withheld_text_put_copy_that_the_intro_queue_does_not_take_stays_queued_and_counts() {
    let step = StepClock::new();
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, step.clone()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger
        .confirm_senders(&crate::NetworkId::public(), &card_at(&bob, 2))
        .await
        .unwrap();
    keep_grant_of(&alice, &bob);
    let waiting = a_text_waiting_for_a_put(&messenger, &mut inbox, &bob, &network, &mesh).await;
    keep_grant_at(&alice, &bob, ALICE_MAILBOX_NODE, 2);
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();
    mesh.answer_intros([refusal()]);

    step.pass(Duration::from_hours(1));
    let report = messenger
        .resend_queued(&mut inbox, &bob_id, &target, &network)
        .await
        .unwrap();

    assert_eq!(
        (report.sent(), report.still_queued(), report.failed()),
        (0, 1, 0),
        "{report:?}"
    );
    assert_eq!(mesh.intro_attempts(), 1, "the intro queue was tried once");
    assert_eq!(
        mesh.all_put_attempts(),
        1,
        "only the first, timed-out attempt"
    );
    assert!(
        matches!(state_of(&alice, &bob, &waiting), Some(CoreState::Queued(_))),
        "the text stays queued under its id"
    );
}

/// Killer: withheld control copies at the head of the queue end before the room check of a send,
/// so a queue that they fill does not refuse the text: it goes by the intro queue.
#[tokio::test]
async fn withheld_control_copies_that_fill_the_queue_do_not_refuse_the_next_send() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger
        .confirm_senders(&crate::NetworkId::public(), &card_at(&bob, 2))
        .await
        .unwrap();
    alice.profile.set_outbox_settings(smallest_device_cap());
    keep_grant_of(&alice, &bob);
    let acks: Vec<_> = (0..16).map(|_| plant_mailbox_copy(&alice, &bob)).collect();
    keep_grant_at(&alice, &bob, ALICE_MAILBOX_NODE, 2);
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();

    let sent = messenger
        .send(&mut inbox, &target, &network, b"after sixteen acks")
        .await
        .unwrap();

    assert!(matches!(sent.devices(), [(_, Delivery::Intro)]), "{sent:?}");
    for ack in &acks {
        assert_eq!(
            state_of(&alice, &bob, &ack.id),
            Some(CoreState::Failed(FailureReason::Unreachable))
        );
    }
    assert_eq!(mesh.all_put_attempts(), 0);
}

/// Killer: the own class U node is withheld by its text and by its peer id, so the same node at
/// another address is withheld too, and a node of another peer id is not.
#[tokio::test]
async fn a_put_is_withheld_at_the_class_u_node_by_address_and_by_peer_id_only() {
    let (alice, _bob, node) = scene(false).await;
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let inbox = messenger
        .publish_inbox(&network, &split_roles())
        .await
        .unwrap();
    let same_peer_elsewhere = format!(
        "/ip4/10.9.9.9/tcp/4001/p2p/{}",
        fixed_peer_id(ALICE_MAILBOX_NODE)
    );

    assert!(inbox.withholds_put_at(&node_address(ALICE_MAILBOX_NODE)));
    assert!(
        inbox.withholds_put_at(&same_peer_elsewhere),
        "the same peer id at another address"
    );
    assert!(!inbox.withholds_put_at(&node_address(2)));
}
