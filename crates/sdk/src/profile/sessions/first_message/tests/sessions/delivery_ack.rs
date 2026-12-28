// SPDX-License-Identifier: AGPL-3.0-only
//! The acknowledgement of a delivered text on real profiles (ADR 0021 section
//! 2.6.2): a text of an accepted correspondent hands one acknowledgement, which
//! is sealed on the stored session and queued as a control copy by a `Put`
//! only, and never past its share of the total cap; a stranger's text hands
//! none; the acknowledgement ends only the copy of its id that awaits it, or was
//! sealed again and is still queued, under the address of the device it came from.
//! Real `SQLCipher` files, real libsignal sessions, real signed records; the
//! only double is the directory connection.

use pigeon_core::{
    outbox::{
        settings::{OutboxSettings, OutboxValues},
        state::{Admission, CopyKind, DeliveryState, Round, Trigger},
    },
    payload::{BlobSource, SizeClass},
};
use pigeon_crypto::session::record::SessionRecordAddress;

use super::grants::{received_grant, with_mailbox};
use super::*;
use pigeon_store::{error::StoreError, seen_messages::Seen};

use crate::profile::{
    AckDue, CopyRoute, QueueCopy,
    devices::grants::{
        gate::GrantSource,
        send::{PeerDevice, SendContent},
    },
    sessions::device_send::ack_fault,
    sessions::first_message::Replies,
};

/// `from` seals `text` for the device of `to` and keeps it as a copy of a
/// text: the blob and the id of the copy.
async fn send_text(
    from: &Party,
    to: &mut Party,
    text: &[u8],
) -> (Vec<u8>, pigeon_core::outbox::MessageId) {
    let queue = QueueCopy::of_text(
        CopyRoute::Mailbox {
            network: b"public".to_vec(),
        },
        from.profile.sent_row_now(),
    );
    from.holds_the_contact(to);
    let (peer, device_id) = (to.account_id(), to.account.device_id());
    let handle = from.profile.device_account().unwrap();
    let blob = from
        .profile
        .seal_for_device(
            &handle,
            &mut to.served,
            &peer,
            SdkDeviceId::from_crypto(device_id),
            text,
            crate::test_network::SENT_MS,
            &from.profile.use_for_tests(b"public"),
            SdkSizeClass::MailboxPut,
            clock(),
            Some(&queue),
        )
        .await
        .unwrap();
    (blob, queue.id)
}

/// `from` sent `text` to `to` and a node took the copy: the blob and its id.
async fn sent_text(
    from: &Party,
    to: &mut Party,
    text: &[u8],
) -> (Vec<u8>, pigeon_core::outbox::MessageId) {
    let (blob, id) = send_text(from, to, text).await;
    from.profile
        .end_queued_copy(&to.remote(), &id, Trigger::NodeAccepted)
        .unwrap();
    (blob, id)
}

/// `owner` holds `peer` as a contact whose list a node served in this open: the texts of `peer`
/// name their sender, so they are stored and acknowledged.
fn confirms(owner: &Party, peer: &Party) {
    let contact = owner
        .profile
        .accept_contact_crypto(&peer.account_id(), &peer.identity_doc, &peer.device_list)
        .unwrap();
    owner.profile.note_lists_fetched_for_a_test(&contact);
}

/// `party` opens `blob` from its mailbox: what it came to and the replies due.
fn open_with_replies(party: &Party, blob: &[u8]) -> (Read, Replies) {
    party
        .profile
        .inbox(clock())
        .reading(&party.profile.use_for_tests(b"public"))
        .read_handing(&party.account, blob, BlobSource::Mailbox)
        .unwrap()
}

/// `owner` holds a grant of `sender`'s mailbox in `public`.
fn holds_grant_of(owner: &Party, sender: &Party) {
    let device = sender.remote();
    let networks = [public()];
    owner.profile.keep_received_grant(
        &GrantSource {
            held_holder: Some(&device),
            sender: &device,
            sender_networks: &networks,
        },
        &received_grant(b"public"),
    );
}

/// `party` seals and queues the acknowledgement `due` through `directory`.
pub(super) async fn queue_ack(
    party: &Party,
    directory: &mut DirectoryClient<MemoryDirectory>,
    due: AckDue,
) -> Option<SessionRecordAddress> {
    let handle = party.profile.device_account().unwrap();
    // As the receiver does before its first wait.
    party
        .profile
        .keep_ack_owed(&due, &party.profile.use_for_tests(b"public"));
    party
        .profile
        .queue_ack(
            directory,
            &handle,
            &clock(),
            &due,
            &party.profile.use_for_tests(b"public"),
        )
        .await
}

/// Alice sent Bob a first text a node took, Bob opened it, and now Bob made
/// Alice an accepted correspondent, holds her grant and opened her second
/// text: the parties, the acknowledgement it handed and the ids of both copies.
pub(super) async fn acknowledged_scene()
-> (Party, Party, AckDue, [pigeon_core::outbox::MessageId; 2]) {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    with_mailbox(&bob, b"public");
    let (first, first_id) = sent_text(&alice, &mut bob, b"hello bob").await;
    let (received, replies) = open_with_replies(&bob, &first);
    assert_eq!(received.as_slice(), b"hello bob");
    assert!(
        replies.ack.is_none(),
        "a stranger's text hands no acknowledgement"
    );

    bob.profile.accept_request_for_a_test(&alice.account_id());
    holds_grant_of(&bob, &alice);
    confirms(&bob, &alice);
    let (second, second_id) = sent_text(&alice, &mut bob, b"again").await;
    let (_, replies) = open_with_replies(&bob, &second);
    let due = replies
        .ack
        .expect("an accepted correspondent's text hands one");
    (alice, bob, due, [first_id, second_id])
}

#[tokio::test]
async fn a_taken_text_awaits_its_acknowledgement_and_shows_as_sent_until_then() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let (_, id) = send_text(&alice, &mut bob, b"hello bob").await;
    assert_eq!(
        alice.profile.copy_state(&id).unwrap(),
        Some(DeliveryState::Queued(CopyKind::Message(Round::First)))
    );

    alice
        .profile
        .end_queued_copy(&bob.remote(), &id, Trigger::NodeAccepted)
        .unwrap();

    assert_eq!(
        alice.profile.copy_state(&id).unwrap(),
        Some(DeliveryState::AwaitingAck(Round::First))
    );
}

#[tokio::test]
async fn an_accepted_correspondents_text_queues_one_acknowledgement_that_ends_the_copy() {
    let (mut alice, bob, due, [first_id, second_id]) = acknowledged_scene().await;

    let address = queue_ack(&bob, &mut alice.served, due).await;

    let address = address.expect("the acknowledgement is queued");
    assert!(address == SessionRecordAddress::of(&alice.remote()).unwrap());
    let copy = bob
        .profile
        .queue_head(&address, &OwnMailboxes::unread(b"public"))
        .unwrap()
        .unwrap();
    assert_eq!(copy.attempt().kind(), CopyKind::Control);
    assert!(
        copy.route()
            == &pigeon_store::outbox::Route::Mailbox {
                network: b"public".to_vec()
            }
    );

    let (received, replies) = open_with_replies(&alice, copy.blob());
    assert!(matches!(*received, Received::Control), "{received:?}");
    assert!(
        replies.ack.is_none(),
        "an acknowledgement is not acknowledged"
    );
    assert_eq!(
        alice.profile.copy_state(&second_id).unwrap(),
        Some(DeliveryState::Acknowledged)
    );
    // The first text was acknowledged by nobody: it still awaits.
    assert_eq!(
        alice.profile.copy_state(&first_id).unwrap(),
        Some(DeliveryState::AwaitingAck(Round::First))
    );
    // The acknowledgement copy ends as sent when a node takes it.
    bob.profile
        .end_queued_copy(&alice.remote(), copy.id(), Trigger::NodeAccepted)
        .unwrap();
    assert_eq!(
        bob.profile.copy_state(copy.id()).unwrap(),
        Some(DeliveryState::Sent)
    );
}

#[tokio::test]
async fn an_acknowledgement_whose_move_cannot_be_written_leaves_the_copy_awaiting() {
    let (mut alice, bob, due, [_, second_id]) = acknowledged_scene().await;
    let address = queue_ack(&bob, &mut alice.served, due).await.unwrap();
    let copy = bob
        .profile
        .queue_head(&address, &OwnMailboxes::unread(b"public"))
        .unwrap()
        .unwrap();
    let _fault = ack_fault::set(|| Err(StoreError::StorageMissingOrPresent));

    let (received, _) = open_with_replies(&alice, copy.blob());

    assert!(matches!(*received, Received::Control), "{received:?}");
    assert_eq!(
        alice.profile.copy_state(&second_id).unwrap(),
        Some(DeliveryState::AwaitingAck(Round::First)),
        "the move failed after the ratchet step: the copy awaits, and the wait seals it again"
    );
}

#[tokio::test]
async fn a_message_request_that_is_not_accepted_gets_no_acknowledgement() {
    // Not accepted covers a request the user declines and one never answered:
    // neither makes the sender an accepted correspondent.
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    with_mailbox(&bob, b"public");
    // Bob even holds a grant of Alice's mailbox: only the acceptance is missing.
    holds_grant_of(&bob, &alice);
    let alices = SessionRecordAddress::of(&alice.remote()).unwrap();

    for text in [&b"hello bob"[..], b"are you there"] {
        let (sealed, id) = sent_text(&alice, &mut bob, text).await;
        let (received, replies) = open_with_replies(&bob, &sealed);
        assert_eq!(received.as_slice(), text);
        assert!(replies.ack.is_none(), "a request is not acknowledged");
        assert!(
            matches!(
                super::seen_messages::entry(&bob, &alice, &id),
                Some(Seen::Owed(_))
            ),
            "it is stored owed, and nothing is sent for it"
        );
        assert!(bob.profile.owed_acks(None).is_empty());
        assert!(
            bob.profile
                .queue_head(&alices, &OwnMailboxes::unread(b"public"))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            alice.profile.copy_state(&id).unwrap(),
            Some(DeliveryState::AwaitingAck(Round::First))
        );
    }
}

#[tokio::test]
async fn adding_the_sender_as_a_correspondent_queues_nothing_and_the_next_settle_with_the_grant_held_queues_one()
 {
    let mut alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    with_mailbox(&bob, b"public");
    holds_grant_of(&bob, &alice);
    let (sealed, id) = sent_text(&alice, &mut bob, b"hello bob").await;
    let (_, replies) = open_with_replies(&bob, &sealed);
    assert!(replies.ack.is_none());
    assert!(matches!(
        super::seen_messages::entry(&bob, &alice, &id),
        Some(Seen::Owed(_))
    ));

    bob.profile.accept_request_for_a_test(&alice.account_id());

    let alices = SessionRecordAddress::of(&alice.remote()).unwrap();
    assert!(
        bob.profile
            .queue_head(&alices, &OwnMailboxes::unread(b"public"))
            .unwrap()
            .is_none(),
        "the add queues no acknowledgement"
    );
    assert_eq!(
        alice.profile.copy_state(&id).unwrap(),
        Some(DeliveryState::AwaitingAck(Round::First))
    );

    // The next drain, with the grant held, lists the one owed entry and queues one copy.
    let mut due = bob.profile.owed_acks(None);
    assert_eq!(due.len(), 1);
    let address = queue_ack(&bob, &mut alice.served, due.remove(0))
        .await
        .expect("queued");
    let copy = bob
        .profile
        .queue_head(&address, &OwnMailboxes::unread(b"public"))
        .unwrap()
        .unwrap();
    open_with_replies(&alice, copy.blob());
    assert_eq!(
        alice.profile.copy_state(&id).unwrap(),
        Some(DeliveryState::Acknowledged)
    );
    assert!(
        bob.profile.owed_acks(None).is_empty(),
        "the entry was settled by the one queueing"
    );
}

#[tokio::test]
async fn no_acknowledgement_is_queued_without_a_grant_of_the_senders_mailbox() {
    let mut alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    with_mailbox(&bob, b"public");
    confirms(&bob, &alice);
    bob.profile.accept_request_for_a_test(&alice.account_id());
    let (sealed, _) = sent_text(&alice, &mut bob, b"hello bob").await;
    let (_, replies) = open_with_replies(&bob, &sealed);
    let due = replies
        .ack
        .expect("an accepted correspondent's text hands one");

    let address = queue_ack(&bob, &mut alice.served, due).await;

    assert!(address.is_none());
    let alices = SessionRecordAddress::of(&alice.remote()).unwrap();
    assert!(
        bob.profile
            .queue_head(&alices, &OwnMailboxes::unread(b"public"))
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn an_acknowledgement_from_another_device_ends_no_copy_of_the_device_it_names() {
    let (mut alice, _bob, _due, [_, second_id]) = acknowledged_scene().await;
    let carol = party("carol", 3).await;
    alice
        .profile
        .add_correspondent_crypto(&carol.account_id())
        .unwrap();
    // Carol, an accepted correspondent too, names the copy Alice sent Bob.
    carol.holds_the_contact(&alice);
    let handle = carol.profile.device_account().unwrap();
    let (alice_account, alice_device) = (alice.account_id(), alice.account.device_id());
    let ack = carol
        .profile
        .seal_content_for_device(
            &handle,
            &mut alice.served,
            PeerDevice {
                peer: &alice_account,
                device_id: alice_device,
            },
            &SendContent::ack(
                second_id,
                &carol.profile.use_for_tests(b"public"),
                SizeClass::MailboxPut,
            ),
            clock(),
            None,
        )
        .await
        .unwrap();

    let (received, replies) = open_with_replies(&alice, &ack);

    assert!(matches!(*received, Received::Control), "{received:?}");
    assert!(replies.ack.is_none());
    assert_eq!(
        alice.profile.copy_state(&second_id).unwrap(),
        Some(DeliveryState::AwaitingAck(Round::First)),
        "only an acknowledgement on the session of Bob's device ends it"
    );
}

/// Sets a total cap of 32 on `bob`, so acknowledgements may take 16 of it,
/// and queues 16 acknowledgement copies for `carol`: the share is full.
pub(super) async fn fill_the_acknowledgement_share(bob: &Party) {
    fill_the_rest_of_the_acknowledgement_share(bob, 0).await;
}

/// As [`fill_the_acknowledgement_share`], for a `bob` whose queue holds `held` acknowledgement
/// copies already: it queues the other `16 - held` for `carol`.
pub(super) async fn fill_the_rest_of_the_acknowledgement_share(bob: &Party, held: usize) {
    let carol = party("carol", 3).await;
    bob.profile.set_outbox_settings(
        OutboxSettings::new(OutboxValues {
            per_device: 16,
            per_account: 16,
            total: 32,
            awaiting_per_account: 16,
            awaiting_total: 32,
            ..OutboxValues::default()
        })
        .unwrap(),
    );
    let now = bob.profile.outbox_now().unwrap();
    for _ in held..16 {
        let queue = QueueCopy::fresh(CopyRoute::Mailbox {
            network: b"public".to_vec(),
        });
        bob.profile
            .queue_admitted_for_tests(
                &carol.remote(),
                &queue,
                Admission::Acknowledgement,
                &[7; 100],
                now,
            )
            .unwrap();
    }
}

#[tokio::test]
async fn acknowledgements_that_fill_their_share_of_the_queue_leave_the_users_own_sends_room() {
    let (mut alice, bob, due, _) = acknowledged_scene().await;
    fill_the_acknowledgement_share(&bob).await;

    assert!(matches!(
        bob.profile
            .check_outbox_room(&alice.remote(), Admission::Acknowledgement),
        Err(SdkError::OutboxFull(
            crate::messenger::OutboxCap::AcknowledgementShare
        ))
    ));
    assert!(queue_ack(&bob, &mut alice.served, due).await.is_none());
    let alices = SessionRecordAddress::of(&alice.remote()).unwrap();
    assert!(
        bob.profile
            .queue_head(&alices, &OwnMailboxes::unread(b"public"))
            .unwrap()
            .is_none()
    );

    // The user's own text is still taken.
    let (_, id) = send_text(&bob, &mut alice, b"a reply").await;
    assert_eq!(
        bob.profile.copy_state(&id).unwrap(),
        Some(DeliveryState::Queued(CopyKind::Message(Round::First)))
    );
}

#[tokio::test]
async fn an_acknowledgement_past_its_share_is_refused_at_the_commit_and_nothing_is_queued() {
    let (mut alice, bob, _due, [_, second_id]) = acknowledged_scene().await;
    fill_the_acknowledgement_share(&bob).await;
    let handle = bob.profile.device_account().unwrap();
    let (public, alice_device) = (public(), alice.remote());
    let queue = QueueCopy::fresh(CopyRoute::Mailbox {
        network: public.as_bytes().to_vec(),
    });

    // No room check before the seal: the commit itself refuses the 17th.
    let sealed = bob
        .profile
        .seal_on_stored_session(
            &handle,
            &mut alice.served,
            &alice_device,
            &SendContent::ack(
                second_id,
                &bob.profile.use_for_tests(b"public"),
                SizeClass::MailboxPut,
            ),
            clock(),
            Some(&queue),
        )
        .await;

    assert!(matches!(
        sealed,
        Err(SdkError::OutboxFull(
            crate::messenger::OutboxCap::AcknowledgementShare
        ))
    ));
    let alices = SessionRecordAddress::of(&alice_device).unwrap();
    assert!(
        bob.profile
            .queue_head(&alices, &OwnMailboxes::unread(b"public"))
            .unwrap()
            .is_none()
    );
}

#[test]
fn an_acknowledgement_is_admitted_under_the_acknowledgement_share() {
    let id = pigeon_core::outbox::MessageId::from_bytes([3; 16]);
    let used = crate::profile::UseOfNetwork::not_asked_for_tests(b"public");

    let content = SendContent::ack(id, &used, SizeClass::MailboxPut);

    assert_eq!(content.admission(), Admission::Acknowledgement);
}
