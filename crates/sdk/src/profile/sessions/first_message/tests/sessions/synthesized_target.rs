// SPDX-License-Identifier: AGPL-3.0-only
//! The target this device makes of a held contact (`Messenger::target_of_contact`, ADR 0021
//! section 2.16): a send, an accept, a send behind a queued `Put` copy and a resend to it never
//! `Put`, so no node is shown the contact's mailbox id with a write proof unless the contact named
//! that node in a card it issued. Alice's roles are split (her mailbox at node 1, her directory at
//! node 2); the node of the scene serves Bob's records; Alice holds Bob's grant. The node is the
//! mesh double; the keys, sessions and records are real.

use std::time::Duration;

use pigeon_core::outbox::state::{CopyKind, DeliveryState as CoreState, FailureReason};
use pigeon_crypto::error::RecordError;
use pigeon_store::outbox::Route;

use super::{
    history::{OneNode, node_of},
    outbox::smallest_device_cap,
    outbox_paths::{keep_grant_of, plant_mailbox_copy},
    outbox_resend::{StepClock, card_at, node_address, scene},
    *,
};
use crate::{
    MessagingTarget, Messenger, NodeRoles, Receiver, ResendReport, TargetProvenance,
    error::{RecordCause, TransportError},
    handle::{Handle, HandleLimits, OutgoingText},
    identifiers::AccountId as SdkAccountId,
    linking::test_support::ScriptedNode,
    messenger::{Delivery, OutboxCap},
    port::{LinkingConnector, NodeConnector},
    test_mesh::Mesh,
    test_network::fixed_peer_id,
};

/// Alice's roles: her own mailbox at node 1, her directory and intro queue at node 2.
fn split_roles() -> NodeRoles {
    NodeRoles::choose(&[node_address(1), node_address(2)]).unwrap()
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
async fn a_synthesized_target_never_puts_even_with_a_held_grant() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger.confirm_senders(&card_at(&bob, 2)).await.unwrap();
    keep_grant_of(&alice, &bob);
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();
    assert_eq!(target.provenance(), TargetProvenance::Synthesized);

    let sent = messenger
        .send(&mut inbox, &target, &network, b"to bob")
        .await
        .unwrap();

    assert!(matches!(sent.devices(), [(_, Delivery::Intro)]), "{sent:?}");
    assert_eq!(mesh.all_put_attempts(), 0, "no Put at any node");
    assert!(
        !mesh
            .put_mailboxes()
            .iter()
            .any(|mailbox| *mailbox.as_bytes() == BOB_MAILBOX),
        "Bob's mailbox id reached no node"
    );
    assert_eq!(
        mesh.intro_addresses(),
        [node_address(2)],
        "the one intro went to Alice's directory node"
    );

    // Control: the grant is live, and a card Bob issued takes it to the node it names first.
    let issued = messenger
        .send(&mut inbox, &card_at(&bob, 1), &network, b"by card")
        .await
        .unwrap();
    assert!(
        matches!(issued.devices(), [(_, Delivery::Put)]),
        "{issued:?}"
    );
    assert_eq!(mesh.put_attempts(BOB_MAILBOX), 1);
    assert_eq!(mesh.put_addresses(), [node_address(1)]);
}

#[tokio::test]
async fn accept_to_a_synthesized_target_never_puts() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger.confirm_senders(&card_at(&bob, 2)).await.unwrap();
    keep_grant_of(&alice, &bob);
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();

    let accepted = messenger
        .accept(&mut inbox, &target, &network)
        .await
        .unwrap();

    assert!(
        matches!(accepted.devices(), [(_, Delivery::Intro)]),
        "{accepted:?}"
    );
    assert_eq!(mesh.all_put_attempts(), 0, "no Put at any node");
    assert_eq!(mesh.intro_addresses(), [node_address(2)]);
    assert_eq!(
        mesh.intro_recipients(),
        [(*bob.account_id().as_bytes(), 1)],
        "the grant-only message reached Bob's device by its intro queue"
    );
}

#[tokio::test]
async fn the_target_of_an_unsplit_contact_names_the_nodes_of_its_own_card() {
    let (alice, mut bob, node) = scene(false).await;
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let roles = NodeRoles::choose(&[node_address(2)]).unwrap();
    messenger.confirm_senders(&card_at(&bob, 2)).await.unwrap();
    let bob_node = node_of(&mut bob);
    let bob_messenger = Messenger::new(bob_node, &bob.profile, clock()).unwrap();
    let own_card = bob_messenger.contact_card(&roles).await.unwrap();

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
    messenger.confirm_senders(&card_at(&bob, 2)).await.unwrap();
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
    messenger.confirm_senders(&card_at(&bob, 2)).await.unwrap();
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
            .queue_head(&SessionRecordAddress::of(&bob.remote()).unwrap())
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
async fn a_send_behind_a_queued_put_copy_to_a_synthesized_target_queues_an_intro_copy() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger.confirm_senders(&card_at(&bob, 2)).await.unwrap();
    keep_grant_of(&alice, &bob);
    let ahead = a_text_waiting_for_a_put(&messenger, &mut inbox, &bob, &network, &mesh).await;
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();

    let behind = messenger
        .send(&mut inbox, &target, &network, b"behind")
        .await
        .unwrap();

    assert!(
        matches!(behind.devices(), [(_, Delivery::Queued)]),
        "{behind:?}"
    );
    assert_eq!(
        mesh.all_put_attempts(),
        1,
        "only the card's attempt put: neither copy was put by the target"
    );
    alice
        .profile
        .end_queued_copy(
            &bob.remote(),
            &ahead,
            pigeon_core::outbox::state::Trigger::NodeAccepted,
        )
        .unwrap();
    let head = alice
        .profile
        .queue_head(&SessionRecordAddress::of(&bob.remote()).unwrap())
        .unwrap()
        .unwrap();
    assert!(
        matches!(head.route(), Route::Intro { custodian } if *custodian == fixed_peer_id(2).to_bytes()),
        "the copy behind is an intro copy for Alice's directory node"
    );
}

#[tokio::test]
async fn a_resend_to_a_synthesized_target_leaves_a_put_copy_queued_and_puts_nothing() {
    let step = StepClock::new();
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, step.clone()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger.confirm_senders(&card_at(&bob, 2)).await.unwrap();
    keep_grant_of(&alice, &bob);
    a_text_waiting_for_a_put(&messenger, &mut inbox, &bob, &network, &mesh).await;
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();

    let report = messenger
        .resend_queued(&mut inbox, &bob_id, &target, &network)
        .await
        .unwrap();

    assert_eq!(
        (report.sent(), report.still_queued(), report.failed()),
        (0, 1, 0),
        "{report:?}"
    );
    assert_eq!(
        mesh.all_put_attempts(),
        1,
        "the Put copy was not put again by the target"
    );

    // Control: the copy is live, and a card Bob issued puts it at the node it names first.
    step.pass(Duration::from_hours(1));
    let issued = messenger
        .resend_queued(&mut inbox, &bob_id, &card_at(&bob, 1), &network)
        .await
        .unwrap();
    assert_eq!(issued.sent(), 1, "{issued:?}");
    assert_ne!(issued, ResendReport::default());
    assert_eq!(mesh.put_attempts(BOB_MAILBOX), 2);
    assert_eq!(mesh.put_addresses(), [node_address(1), node_address(1)]);
}

/// The state of copy `id` queued for Bob's device, as Alice's outbox holds it.
fn state_of(alice: &Party, bob: &Party, id: &pigeon_core::outbox::MessageId) -> Option<CoreState> {
    alice
        .profile
        .queue_state(&SessionRecordAddress::of(&bob.remote()).unwrap(), id)
        .unwrap()
}

#[tokio::test]
async fn an_acknowledgement_no_node_can_take_never_holds_the_next_send_to_a_synthesized_target() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger.confirm_senders(&card_at(&bob, 2)).await.unwrap();
    keep_grant_of(&alice, &bob);
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();
    let first = messenger
        .send(&mut inbox, &target, &network, b"first")
        .await
        .unwrap();
    assert!(
        matches!(first.devices(), [(_, Delivery::Intro)]),
        "{first:?}"
    );
    // Bob's text is received: the acknowledgement it made due is queued for the mailbox of his
    // grant, a `Put` copy the target can never send.
    let ack = plant_mailbox_copy(&alice, &bob);

    let second = messenger
        .send(&mut inbox, &target, &network, b"second")
        .await
        .unwrap();

    assert!(
        matches!(second.devices(), [(_, Delivery::Intro)]),
        "the send took its own route, not a place behind the acknowledgement: {second:?}"
    );
    assert_eq!(mesh.all_put_attempts(), 0, "no Put at any node");
    assert_eq!(
        mesh.intro_addresses(),
        [node_address(2), node_address(2)],
        "both texts went to Alice's directory node"
    );
    assert_eq!(
        state_of(&alice, &bob, &ack.id),
        Some(CoreState::Failed(FailureReason::Unreachable)),
        "the acknowledgement ended: no card Bob issued names a node for it"
    );
    assert!(
        alice
            .profile
            .queue_head(&SessionRecordAddress::of(&bob.remote()).unwrap())
            .unwrap()
            .is_none(),
        "nothing is left queued"
    );
}

#[tokio::test]
async fn acknowledgements_no_node_can_take_leave_the_room_a_text_needs() {
    let (alice, bob, node) = scene(false).await;
    alice.profile.set_outbox_settings(smallest_device_cap());
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger.confirm_senders(&card_at(&bob, 2)).await.unwrap();
    keep_grant_of(&alice, &bob);
    let acks: Vec<_> = (0..16).map(|_| plant_mailbox_copy(&alice, &bob)).collect();
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();

    // Control: a card Bob issued names a node for them, so they stay queued and the room is full.
    let refused = messenger
        .send(&mut inbox, &card_at(&bob, 1), &network, b"by card")
        .await
        .unwrap();
    assert!(
        matches!(
            refused.devices(),
            [(_, Delivery::Failed(SdkError::OutboxFull(OutboxCap::Device)))]
        ),
        "{refused:?}"
    );
    assert!(
        acks.iter().all(
            |ack| state_of(&alice, &bob, &ack.id) == Some(CoreState::Queued(CopyKind::Control))
        )
    );

    let sent = messenger
        .send(&mut inbox, &target, &network, b"by name")
        .await
        .unwrap();

    assert!(matches!(sent.devices(), [(_, Delivery::Intro)]), "{sent:?}");
    assert_eq!(mesh.all_put_attempts(), 0);
    assert!(
        acks.iter().all(|ack| state_of(&alice, &bob, &ack.id)
            == Some(CoreState::Failed(FailureReason::Unreachable))),
        "every acknowledgement ended and gave its room back"
    );
}

#[tokio::test]
async fn a_send_behind_a_text_and_an_acknowledgement_to_a_synthesized_target_goes_in_order() {
    let (alice, bob, node) = scene(true).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let mut inbox = messenger.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    messenger.confirm_senders(&card_at(&bob, 2)).await.unwrap();
    keep_grant_of(&alice, &bob);
    let target = messenger.target_of_contact(&bob_id, &roles).unwrap();
    // The node times out the first intro: the text stays queued as an intro copy, and the
    // acknowledgement of a text of Bob's is queued behind it.
    let first = messenger
        .send(&mut inbox, &target, &network, b"first")
        .await
        .unwrap();
    assert!(
        matches!(first.devices(), [(_, Delivery::Queued)]),
        "{first:?}"
    );
    let ack = plant_mailbox_copy(&alice, &bob);

    let second = messenger
        .send(&mut inbox, &target, &network, b"second")
        .await
        .unwrap();

    assert!(
        matches!(second.devices(), [(_, Delivery::Intro)]),
        "the flush sent the first text, ended the acknowledgement behind it and sent this one: {second:?}"
    );
    assert_eq!(mesh.all_put_attempts(), 0);
    assert_eq!(
        state_of(&alice, &bob, &ack.id),
        Some(CoreState::Failed(FailureReason::Unreachable))
    );
    let texts = [
        first.copies()[0].id.to_core(),
        second.copies()[0].id.to_core(),
    ];
    assert!(
        texts
            .iter()
            .all(|id| matches!(state_of(&alice, &bob, id), Some(CoreState::AwaitingAck(_)))),
        "both texts were taken by the node"
    );
    assert_eq!(
        mesh.intro_recipients().len(),
        2,
        "the node took the first text and then the second"
    );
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
        _address: &str,
    ) -> impl std::future::Future<Output = Result<ScriptedNode, TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }
}

/// The owned handle hands the target it made to the messenger as made: a send and an accept
/// through the handle `Put` nothing and reach Bob's device by Alice's directory node only, though
/// she holds his grant; a card Bob issued, through the same handle, takes the grant to the node it
/// names first.
#[tokio::test]
async fn through_the_handle_a_synthesized_target_never_puts() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let path = alice.directory.path().join("profile.db");
    let seed = alice.seed.clone();
    let open = move || {
        Profile::sharing_the_file(|| Profile::open_or_create(&path, PASSWORD.as_bytes(), &seed))
    };
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    runtime.enable_all();
    let handle = Handle::spawn_on(runtime, HandleLimits::default(), clock(), node, open)
        .await
        .unwrap();
    let network = SdkNetworkId::from_proto(public());
    let roles = split_roles();
    let receiver = handle.publish_inbox(&network, &roles).await.unwrap();
    let bob_id = SdkAccountId::from_crypto(bob.account_id());
    handle.confirm_senders(&card_at(&bob, 2)).await.unwrap();
    keep_grant_of(&alice, &bob);
    let target = handle.target_of_contact(&bob_id, &roles).await.unwrap();
    let text = |bytes: &[u8]| OutgoingText::new(bytes.to_vec()).unwrap();

    let sent = handle
        .send(receiver, &target, &network, text(b"to bob"))
        .await
        .unwrap();
    let accepted = handle.accept(receiver, &target, &network).await.unwrap();

    assert!(matches!(sent.devices(), [(_, Delivery::Intro)]), "{sent:?}");
    assert!(
        matches!(accepted.devices(), [(_, Delivery::Intro)]),
        "{accepted:?}"
    );
    assert_eq!(mesh.all_put_attempts(), 0, "no Put at any node");
    assert_eq!(
        mesh.intro_addresses(),
        [node_address(2), node_address(2)],
        "both went to Alice's directory node"
    );

    // Control: the grant is live, and a card Bob issued takes it to the node it names first.
    let issued = handle
        .send(receiver, &card_at(&bob, 1), &network, text(b"by card"))
        .await
        .unwrap();
    assert!(
        matches!(issued.devices(), [(_, Delivery::Put)]),
        "{issued:?}"
    );
    assert_eq!(mesh.put_attempts(BOB_MAILBOX), 1);
    assert_eq!(mesh.put_addresses(), [node_address(1)]);
    handle.close().await.unwrap();
}
