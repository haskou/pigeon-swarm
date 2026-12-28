// SPDX-License-Identifier: AGPL-3.0-only
//! The durable outbox at the profile (ADR 0021 section 2.6.2): the copy of a seal is
//! stored in the transaction that moves the ratchet, a revocation or a seal drops it in the
//! transaction that deletes the session rows, and a cap refuses the send with nothing stored. Real
//! profiles, real libsignal sessions, real signed lists; only the directory is a double.

use std::{cell::Cell, rc::Rc};

use pigeon_core::outbox::{
    MessageId,
    settings::{OutboxSettings, OutboxValues},
    state::{Admission, CopyKind, DeliveryState, DropReason, Round, Trigger},
};
use pigeon_store::error::{OutboxError, StoreError};

use super::confirmation::{alices_revoking_list, serve_list};
use super::{
    revoked_support::{id_reuse_list, learn, revoking_list},
    send_conflict::OtherHandle,
    *,
};
use crate::{
    directory::DirectoryClient,
    port::DirectoryNode,
    profile::{CopyRoute, QueueCopy, sessions::device_send::test_hook},
    scripted::ScriptedNode,
};
use pigeon_proto::directory::{DirectoryResponse, ErrorCode};

/// `from` seals `plaintext` for the device of `to` and keeps the copy: the blob and the copy.
pub(super) async fn send_queued(
    from: &Party,
    to: &mut Party,
    plaintext: &[u8],
) -> (Result<Vec<u8>, SdkError>, QueueCopy) {
    let queue = QueueCopy::of_text(
        CopyRoute::Mailbox {
            network: b"public".to_vec(),
        },
        from.profile.sent_row_now(),
    );
    from.holds_the_contact(to);
    let (peer, device_id) = (to.account_id(), to.account.device_id());
    let handle = from.profile.device_account().unwrap();
    let sealed = from
        .profile
        .seal_for_device(
            &handle,
            &mut to.served,
            &peer,
            SdkDeviceId::from_crypto(device_id),
            plaintext,
            crate::test_network::SENT_MS,
            &from.profile.use_for_tests(b"public"),
            SdkSizeClass::MailboxPut,
            clock(),
            Some(&queue),
        )
        .await;
    (sealed, queue)
}

/// `from` seals `plaintext` for the device `device_id` of `peer` through `directory` and keeps the
/// copy `queue`.
async fn seal_queued_through<N: DirectoryNode>(
    from: &Party,
    directory: &mut DirectoryClient<N>,
    peer: &AccountId,
    device_id: DeviceId,
    queue: &QueueCopy,
) -> Result<Vec<u8>, SdkError> {
    let handle = from.profile.device_account().unwrap();
    from.profile
        .seal_for_device(
            &handle,
            directory,
            peer,
            SdkDeviceId::from_crypto(device_id),
            b"a reply",
            crate::test_network::SENT_MS,
            &from.profile.use_for_tests(b"public"),
            SdkSizeClass::MailboxPut,
            clock(),
            Some(queue),
        )
        .await
}

pub(super) fn address_of(party: &Party) -> SessionRecordAddress {
    SessionRecordAddress::of(&party.remote()).unwrap()
}

pub(super) fn state_of(owner: &Party, to: &Party, id: &MessageId) -> Option<DeliveryState> {
    owner.profile.queue_state(&address_of(to), id).unwrap()
}

/// The settings with the smallest cap per device the ranges allow.
pub(super) fn smallest_device_cap() -> OutboxSettings {
    OutboxSettings::new(OutboxValues {
        per_device: 16,
        ..OutboxValues::default()
    })
    .unwrap()
}

#[tokio::test]
async fn a_sealed_copy_is_stored_with_the_session_row_and_is_the_blob_the_seal_returned() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;

    let (sealed, queue) = send_queued(&alice, &mut bob, b"hello").await;
    let sealed_bytes = sealed.unwrap();

    let head = alice
        .profile
        .queue_head(&address_of(&bob), &OwnMailboxes::unread(b"public"))
        .unwrap()
        .unwrap();
    assert_eq!(head.id(), &queue.id);
    assert_eq!(head.blob(), sealed_bytes.as_slice());
    assert_eq!(
        state_of(&alice, &bob, &queue.id),
        Some(DeliveryState::Queued(CopyKind::Message(Round::First)))
    );
    assert_eq!(alice.row_for(&bob).unwrap()[0], SEND_READY);
}

#[tokio::test]
async fn a_send_with_no_queue_stores_no_copy() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;

    send(&alice, &mut bob, b"hello").await.unwrap();

    assert!(
        alice
            .profile
            .queue_head(&address_of(&bob), &OwnMailboxes::unread(b"public"))
            .unwrap()
            .is_none()
    );
    assert!(!alice.profile.queues_account(&bob.account_id()).unwrap());
}

#[tokio::test]
async fn copies_of_one_device_come_out_in_the_order_they_were_queued() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let (_, first) = send_queued(&alice, &mut bob, b"one").await;
    let (_, second) = send_queued(&alice, &mut bob, b"two").await;
    let address = address_of(&bob);

    let head = alice
        .profile
        .queue_head(&address, &OwnMailboxes::unread(b"public"))
        .unwrap()
        .unwrap();
    assert_eq!(head.id(), &first.id);
    alice
        .profile
        .end_queued_copy(&bob.remote(), &first.id, Trigger::NodeAccepted)
        .unwrap();

    let head = alice
        .profile
        .queue_head(&address, &OwnMailboxes::unread(b"public"))
        .unwrap()
        .unwrap();
    assert_eq!(head.id(), &second.id);
    assert_eq!(
        state_of(&alice, &bob, &first.id),
        Some(DeliveryState::AwaitingAck(Round::First))
    );
}

#[tokio::test]
async fn a_failure_between_the_seal_and_the_commit_leaves_neither_a_moved_ratchet_nor_a_copy() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    send(&alice, &mut bob, b"first").await.unwrap();
    let other = OtherHandle::of(&alice, &bob);
    let (bob_id, bob_doc) = (bob.account_id(), bob.identity_doc.clone());
    let revoking = revoking_list(&bob, FIRST_VERSION + 1);
    let rounds = Rc::new(Cell::new(0_usize));
    let _hook = test_hook::set({
        let rounds = Rc::clone(&rounds);
        move || {
            rounds.set(rounds.get() + 1);
            if rounds.get() == 1 {
                other
                    .profile
                    .accept_contact_crypto(&bob_id, &bob_doc, &revoking)
                    .unwrap();
            }
        }
    });

    let (sealed, queue) = send_queued(&alice, &mut bob, b"second").await;

    assert!(is_device_not_active(&sealed), "{sealed:?}");
    assert_eq!(rounds.get(), 1);
    assert!(
        alice.row_for(&bob).is_none(),
        "the revocation deleted the row and no round wrote it back"
    );
    assert_eq!(
        state_of(&alice, &bob, &queue.id),
        None,
        "no copy of the lost round"
    );
    assert!(!alice.profile.queues_account(&bob.account_id()).unwrap());
}

#[tokio::test]
async fn a_cap_reached_in_the_commit_rolls_the_ratchet_and_the_copy_back() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    alice.profile.set_outbox_settings(smallest_device_cap());
    for _ in 0..16 {
        send_queued(&alice, &mut bob, b"fill").await.0.unwrap();
    }
    let row_before = alice.row_for(&bob).unwrap();

    let (sealed, queue) = send_queued(&alice, &mut bob, b"one too many").await;

    assert!(
        matches!(
            sealed,
            Err(SdkError::OutboxFull(crate::messenger::OutboxCap::Device))
        ),
        "{sealed:?}"
    );
    assert_eq!(
        alice.row_for(&bob).unwrap(),
        row_before,
        "the ratchet did not move"
    );
    assert_eq!(state_of(&alice, &bob, &queue.id), None);
}

#[tokio::test]
async fn the_room_check_before_the_seal_refuses_at_the_device_cap_and_names_the_cap() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    alice.profile.set_outbox_settings(smallest_device_cap());
    alice
        .profile
        .check_outbox_room(&bob.remote(), Admission::Message)
        .unwrap();
    for _ in 0..16 {
        send_queued(&alice, &mut bob, b"fill").await.0.unwrap();
    }

    let refused = alice
        .profile
        .check_outbox_room(&bob.remote(), Admission::Message);

    assert_eq!(
        refused,
        Err(SdkError::OutboxFull(crate::messenger::OutboxCap::Device))
    );
}

#[tokio::test]
async fn a_revocation_drops_the_queued_copy_in_the_transaction_that_deletes_the_row() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let (_, queue) = send_queued(&alice, &mut bob, b"hello").await;
    let address = address_of(&bob);

    learn(&alice, &bob, &revoking_list(&bob, FIRST_VERSION + 1)).unwrap();

    assert!(alice.row_for(&bob).is_none(), "the row is gone");
    assert!(
        alice
            .profile
            .queue_head(&address, &OwnMailboxes::unread(b"public"))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        alice.profile.queue_state(&address, &queue.id).unwrap(),
        Some(DeliveryState::Dropped(DropReason::Revoked))
    );
}

#[tokio::test]
async fn a_failed_write_beside_the_revocation_keeps_the_copy_with_the_row() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let (_, queue) = send_queued(&alice, &mut bob, b"hello").await;
    let read = alice.profile.read_contact(&bob.account_id()).unwrap();
    let held = read.as_ref().map(|read| &read.contact);
    let acceptance = crate::contacts::accept_from(
        crate::contacts::Source::Served,
        held,
        crate::contacts::KnownTrust::default(),
        &bob.account_id(),
        &bob.identity_doc,
        &revoking_list(&bob, FIRST_VERSION + 1),
    )
    .result
    .unwrap();

    let refused = alice.profile.store_contact_with(
        &bob.account_id(),
        read.as_ref(),
        &acceptance.contact,
        |_| {
            Err(StoreError::Session(
                pigeon_store::error::SessionError::SessionRecordNotWritten,
            ))
        },
    );

    assert!(refused.is_err());
    assert!(alice.row_for(&bob).is_some(), "the deletion rolled back");
    assert_eq!(
        state_of(&alice, &bob, &queue.id),
        Some(DeliveryState::Queued(CopyKind::Message(Round::First)))
    );
}

#[tokio::test]
async fn a_new_holder_of_a_reused_id_gets_no_copy_of_the_revoked_key() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let (_, queue) = send_queued(&alice, &mut bob, b"for the old key").await;
    let old = address_of(&bob);

    let (list, _newcomer) = id_reuse_list(&bob, FIRST_VERSION + 1);
    learn(&alice, &bob, &list).unwrap();

    assert_eq!(
        alice.profile.queue_state(&old, &queue.id).unwrap(),
        Some(DeliveryState::Dropped(DropReason::Revoked))
    );
    let holder = alice
        .profile
        .contact_crypto(&bob.account_id())
        .unwrap()
        .unwrap()
        .holder_of(bob.account.device_id())
        .unwrap();
    assert!(SessionRecordAddress::of(&holder).unwrap() != old);
    assert!(
        alice
            .profile
            .queue_head(
                &SessionRecordAddress::of(&holder).unwrap(),
                &OwnMailboxes::unread(b"public")
            )
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn the_seal_of_an_account_drops_every_copy_of_it_and_only_its_copies() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let mut carol = party("carol", 3).await;
    let (_, for_bob) = send_queued(&alice, &mut bob, b"to bob").await;
    let (_, for_carol) = send_queued(&alice, &mut carol, b"to carol").await;

    let dropped = alice
        .profile
        .database
        .transaction(|transaction| {
            alice
                .profile
                .drop_queued_for_account(transaction, &bob.account_id())
        })
        .unwrap();

    assert_eq!(dropped, 1);
    assert_eq!(
        state_of(&alice, &bob, &for_bob.id),
        Some(DeliveryState::Dropped(DropReason::AccountSealed))
    );
    assert_eq!(
        state_of(&alice, &carol, &for_carol.id),
        Some(DeliveryState::Queued(CopyKind::Message(Round::First)))
    );
}

#[tokio::test]
async fn a_drop_in_a_transaction_that_rolls_back_keeps_the_copies() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let (_, queue) = send_queued(&alice, &mut bob, b"hello").await;

    let refused: Result<(), StoreError> = alice.profile.database.transaction(|transaction| {
        alice
            .profile
            .drop_queued_for_account(transaction, &bob.account_id())?;
        Err(StoreError::Outbox(OutboxError::AddressInvalid))
    });

    assert!(refused.is_err());
    assert_eq!(
        state_of(&alice, &bob, &queue.id),
        Some(DeliveryState::Queued(CopyKind::Message(Round::First)))
    );
}

#[tokio::test]
async fn a_copy_that_left_queued_never_returns_to_queued_and_a_revocation_ends_it() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let (_, queue) = send_queued(&alice, &mut bob, b"hello").await;
    alice
        .profile
        .end_queued_copy(&bob.remote(), &queue.id, Trigger::NodeAccepted)
        .unwrap();

    // A second end of a kind that only a queued copy has changes nothing: a text a node took
    // awaits its acknowledgement, and only that acknowledgement, the age of its message or the
    // end of its re-sealed round moves it (`reseal.rs`).
    for trigger in [Trigger::CustodianRefused, Trigger::NodeAccepted] {
        alice
            .profile
            .end_queued_copy(&bob.remote(), &queue.id, trigger)
            .unwrap();
        assert_eq!(
            state_of(&alice, &bob, &queue.id),
            Some(DeliveryState::AwaitingAck(Round::First))
        );
    }
    learn(&alice, &bob, &revoking_list(&bob, FIRST_VERSION + 1)).unwrap();
    assert_eq!(
        state_of(&alice, &bob, &queue.id),
        Some(DeliveryState::Dropped(DropReason::Revoked)),
        "a revocation ends a copy a node took too: nothing is sealed again for a revoked key"
    );
}

#[tokio::test]
async fn a_queued_copy_survives_a_restart_and_is_the_head_after_it() {
    let mut alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let (_, queue) = send_queued(&alice, &mut bob, b"hello").await;

    alice.restart();

    let head = alice
        .profile
        .queue_head(&address_of(&bob), &OwnMailboxes::unread(b"public"))
        .unwrap()
        .unwrap();
    assert_eq!(head.id(), &queue.id);
    assert!(alice.profile.queues_account(&bob.account_id()).unwrap());
}

// The profile seals nothing for a record whose confirmation fails. The messenger keeps the text
// of such a send as a pending row and seals it once the keys arrive (`keepable` in
// `messenger/send/pending.rs`; the keep and the seal are pinned in `pending.rs` of this folder).
#[tokio::test]
async fn an_unconfirmed_record_whose_confirmation_fails_seals_nothing_and_stays_unconfirmed() {
    let (alice, bob) = bob_bound_alices_first_message().await;
    let before = bob.row_for(&alice).unwrap();
    let (peer, device_id) = (alice.account_id(), alice.account.device_id());

    // A node that says nothing, and a node that does not know the account: neither confirms.
    for answers in [vec![], vec![DirectoryResponse::error(ErrorCode::NotFound)]] {
        let mut node = DirectoryClient::new(ScriptedNode::answering(answers));
        let queue = QueueCopy::of_text(
            CopyRoute::Mailbox {
                network: b"public".to_vec(),
            },
            bob.profile.sent_row_now(),
        );

        let refused = seal_queued_through(&bob, &mut node, &peer, device_id, &queue).await;

        assert!(refused.is_err(), "{refused:?}");
        assert!(!is_device_not_active(&refused), "{refused:?}");
        assert_eq!(
            bob.row_for(&alice).unwrap(),
            before,
            "still `0x01`, unchanged"
        );
        assert_eq!(
            state_of(&bob, &alice, &queue.id),
            None,
            "nothing was sealed"
        );
        assert!(!bob.profile.queues_account(&peer).unwrap());
    }
}

#[tokio::test]
async fn a_list_that_gives_the_id_of_an_unconfirmed_record_to_a_new_key_queues_nothing() {
    let (mut alice, bob) = bob_bound_alices_first_message().await;
    let old = address_of(&alice);
    let revoking = alices_revoking_list(&alice, FIRST_VERSION + 1, true);
    serve_list(&mut alice, revoking).await;
    let (peer, device_id) = (alice.account_id(), alice.account.device_id());
    let queue = QueueCopy::of_text(
        CopyRoute::Mailbox {
            network: b"public".to_vec(),
        },
        bob.profile.sent_row_now(),
    );

    let refused = seal_queued_through(&bob, &mut alice.served, &peer, device_id, &queue).await;

    assert!(is_device_not_active(&refused), "{refused:?}");
    assert!(
        bob.row_for(&alice).is_none(),
        "the revoked key lost its row"
    );
    assert_eq!(bob.profile.queue_state(&old, &queue.id).unwrap(), None);
    let holder = bob
        .profile
        .contact_crypto(&peer)
        .unwrap()
        .unwrap()
        .holder_of(device_id)
        .unwrap();
    assert!(
        bob.profile
            .queue_head(
                &SessionRecordAddress::of(&holder).unwrap(),
                &OwnMailboxes::unread(b"public")
            )
            .unwrap()
            .is_none(),
        "the new holder of the id has no copy"
    );
}
