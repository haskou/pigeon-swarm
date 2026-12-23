// SPDX-License-Identifier: AGPL-3.0-only
//! The lasting id of a sent message (ADR 0021 section 2.6.2, "The id of a sent message"): a send
//! names the history row it stored, the own rows of a history page carry the same id also after a
//! reopen, the delivery of the message is read by that id alone (with several devices, and for a
//! copy whose finished record was pruned), a deleted row never answers for the message that took
//! its index, and the contacts that still have something to send are listed from the names of
//! the outbox. The keys, sessions and rows are real; the node is the mesh double.

use std::sync::Arc;

use pigeon_core::outbox::state::DropReason;
use pigeon_platform::clock::ManualClock;
use pigeon_store::{history::Cursor, outbox};

use super::{
    history::OneNode,
    outbox_resend::refusal,
    pending_scene::{Kept, parties, start, two_devices},
    *,
};
use crate::{
    CopyOfRow, DeliveryState, HistoryRowId, Messenger, RowDelivery, ToSendKinds,
    identifiers::AccountId as SdkAccountId,
    messenger::{Delivery, DeviceDelivery},
    port::{DirectoryConnector, NodeConnector},
    test_support::mesh::Mesh,
};

/// The ids of the rows of the conversation with `peer`, newest first, as a history page of
/// `owner` gives them.
fn row_ids(owner: &Party, peer: &Party) -> Vec<HistoryRowId> {
    owner
        .profile
        .history_page(&peer.account_id(), None, 100)
        .unwrap()
        .messages()
        .iter()
        .map(|message| HistoryRowId::from_core(message.id()))
        .collect()
}

/// A messenger of `alice` over the node whose parts are given: what a next run builds.
fn messenger_of<'a>(
    alice: &'a Party,
    node: &(Mesh, Arc<std::sync::Mutex<MemoryDirectory>>),
    clock: &ManualClock,
) -> Messenger<'a, OneNode> {
    let node = OneNode {
        directory: Arc::clone(&node.1),
        mesh: node.0.clone(),
    };
    Messenger::new(node, &alice.profile, Arc::new(clock.wall_clock())).unwrap()
}

fn answers<C: NodeConnector + DirectoryConnector>(
    messenger: &Messenger<'_, C>,
    ids: &[HistoryRowId],
) -> Vec<RowDelivery> {
    messenger
        .delivery_of_rows(ids)
        .unwrap()
        .into_iter()
        .map(Result::unwrap)
        .collect()
}

fn one(device: u8, copy: CopyOfRow) -> RowDelivery {
    RowDelivery::Copies {
        devices: 1,
        copies: vec![device_delivery(device, copy)],
    }
}

fn device_delivery(device: u8, copy: CopyOfRow) -> DeviceDelivery {
    DeviceDelivery::for_tests(device, copy)
}

#[tokio::test]
async fn a_send_names_its_row_and_the_page_carries_the_same_id_after_a_reopen() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let report = {
        let mut run = Kept::stored(&alice, &bob, node, clock.clone()).await;
        run.send(b"to bob").await.unwrap()
    };
    let id = report.history_row().expect("a text names its row");
    assert_eq!(row_ids(&alice, &bob), [id]);

    alice.restart();

    assert_eq!(
        row_ids(&alice, &bob),
        [id],
        "the id is the same after a reopen"
    );
}

#[tokio::test]
async fn two_equal_texts_have_two_ids_and_each_answers_for_its_own_copies() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock.clone()).await;

    let first = run.send(b"same").await.unwrap();
    let second = run.send(b"same").await.unwrap();

    let (first_id, second_id) = (first.history_row().unwrap(), second.history_row().unwrap());
    assert_ne!(first_id, second_id);
    assert_eq!(row_ids(&alice, &bob), [second_id, first_id]);
    let answered = run
        .messenger
        .delivery_of_rows(&[first_id, second_id])
        .unwrap();
    assert_eq!(answered.len(), 2);
    for (answer, report) in answered.into_iter().zip([&first, &second]) {
        let RowDelivery::Copies { copies, .. } = answer.unwrap() else {
            panic!("a stored row answers");
        };
        assert_eq!(copies.len(), 1);
        assert_eq!(
            report.copies()[0].device,
            copies[0].device(),
            "the copy listed is the copy the report named"
        );
    }
}

#[tokio::test]
async fn the_id_of_a_send_still_reads_its_delivery_when_the_page_read_fails() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock.clone()).await;
    let report = run.send(b"to bob").await.unwrap();
    let id = report.history_row().unwrap();

    let page = alice
        .profile
        .history_page(&bob.account_id(), Some(Cursor::new(99)), 10);

    assert!(page.is_err(), "a cursor past the end is refused");
    assert_eq!(
        run.messenger
            .delivery_of_rows(&[id])
            .unwrap()
            .remove(0)
            .unwrap(),
        one(1, CopyOfRow::State(DeliveryState::Sent)),
        "the answer of the send is enough to read the delivery"
    );
}

#[tokio::test]
async fn the_row_id_is_never_a_copy_id_and_no_copy_on_the_wire_carries_it() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock.clone()).await;
    let report = run.send(b"to bob").await.unwrap();
    let id = *report.history_row().unwrap().as_bytes();

    for copy in report.copies() {
        assert_ne!(copy.id.as_bytes(), &id, "the row id is no copy id");
    }
    let held = |bytes: &[u8]| bytes.windows(id.len()).any(|window| window == id);
    for name in alice.profile.database.names_with_prefix("outbox.").unwrap() {
        let value = alice.profile.database.get(&name).unwrap().unwrap();
        assert!(
            !held(&value),
            "a record of the outbox holds the row id: {name}"
        );
    }
    for intro in run.mesh.stored_intros() {
        assert!(!held(&intro.blob), "an intro blob holds the row id");
    }
}

#[tokio::test]
async fn the_delivery_of_two_devices_is_read_per_device_after_a_reopen() {
    let clock = start();
    let (mut alice, bob, _second, node, _directory) = two_devices(&clock).await;
    let parts = (node.mesh.clone(), Arc::clone(&node.directory));
    let id = {
        let mut run = Kept::stored(&alice, &bob, node, clock.clone()).await;
        run.directory_budget
            .store(2, std::sync::atomic::Ordering::SeqCst);
        let sent = run.send(b"to bob").await.unwrap();
        assert!(
            matches!(
                sent.devices(),
                [(_, Delivery::Intro), (_, Delivery::Queued)]
            ),
            "{sent:?}"
        );
        sent.history_row().unwrap()
    };

    alice.restart();

    let messenger = messenger_of(&alice, &parts, &clock);
    assert_eq!(
        answers(&messenger, &[id]),
        [RowDelivery::Copies {
            devices: 2,
            copies: vec![
                device_delivery(1, CopyOfRow::State(DeliveryState::Sent)),
                device_delivery(2, CopyOfRow::State(DeliveryState::Pending)),
            ],
        }]
    );
}

#[tokio::test]
async fn a_copy_that_ended_and_was_pruned_is_gone_and_not_waiting() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock.clone()).await;
    run.mesh.answer_intros((0..40).map(|_| refusal()));
    let sent = run.send(b"to bob").await.unwrap();
    assert!(
        matches!(sent.devices(), [(_, Delivery::Queued)]),
        "{sent:?}"
    );
    let id = sent.history_row().unwrap();
    let address = SessionRecordAddress::of(&bob.remote()).unwrap();
    alice
        .profile
        .drop_queued_for_address(&address, DropReason::Revoked)
        .unwrap();
    assert_eq!(
        run.messenger
            .delivery_of_rows(&[id])
            .unwrap()
            .remove(0)
            .unwrap(),
        one(
            1,
            CopyOfRow::State(DeliveryState::from_core(
                pigeon_core::outbox::state::DeliveryState::Dropped(DropReason::Revoked)
            ))
        )
    );

    let settings = alice.profile.outbox_settings();
    alice
        .profile
        .database
        .transaction(|transaction| outbox::prune_terminal_in(transaction, &settings, u64::MAX / 2))
        .unwrap();

    assert_eq!(
        run.messenger
            .delivery_of_rows(&[id])
            .unwrap()
            .remove(0)
            .unwrap(),
        one(1, CopyOfRow::Gone),
        "the finished record is pruned: not waiting, and not a state either"
    );
}

#[tokio::test]
async fn after_a_delete_the_old_id_is_unknown_and_the_new_message_at_index_0_answers_for_itself() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let parts = (node.mesh.clone(), Arc::clone(&node.directory));
    let old = {
        let mut run = Kept::stored(&alice, &bob, node, clock.clone()).await;
        run.send(b"old").await.unwrap().history_row().unwrap()
    };
    alice
        .profile
        .delete_history_crypto(&bob.account_id())
        .unwrap();
    let new = {
        let node = OneNode {
            directory: Arc::clone(&parts.1),
            mesh: parts.0.clone(),
        };
        let mut run = Kept::stored(&alice, &bob, node, clock.clone()).await;
        run.send(b"new").await.unwrap().history_row().unwrap()
    };
    assert_ne!(old, new);

    alice.restart();

    let messenger = messenger_of(&alice, &parts, &clock);
    let [old_answer, new_answer] = <[RowDelivery; 2]>::try_from(answers(&messenger, &[old, new]))
        .ok()
        .unwrap();
    assert_eq!(old_answer, RowDelivery::Unknown);
    assert!(
        matches!(new_answer, RowDelivery::Copies { ref copies, .. } if copies.len() == 1),
        "{new_answer:?}"
    );
}

fn to_send_of(
    alice: &Party,
    parts: &(Mesh, Arc<std::sync::Mutex<MemoryDirectory>>),
    clock: &ManualClock,
) -> Vec<(SdkAccountId, ToSendKinds)> {
    messenger_of(alice, parts, clock)
        .contacts_to_send()
        .unwrap()
}

#[tokio::test]
async fn a_contact_with_a_queued_copy_is_listed_after_a_reopen_and_one_with_nothing_is_not() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let parts = (node.mesh.clone(), Arc::clone(&node.directory));
    {
        let mut run = Kept::stored(&alice, &bob, node, clock.clone()).await;
        assert!(to_send_of_run(&run).is_empty(), "nothing was sent yet");
        run.mesh.answer_intros((0..40).map(|_| refusal()));
        let sent = run.send(b"to bob").await.unwrap();
        assert!(
            matches!(sent.devices(), [(_, Delivery::Queued)]),
            "{sent:?}"
        );
    }

    alice.restart();

    let listed = to_send_of(&alice, &parts, &clock);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].0, SdkAccountId::from_crypto(bob.account_id()));
    assert_eq!(
        (
            listed[0].1.queued(),
            listed[0].1.kept(),
            listed[0].1.awaiting_ack()
        ),
        (true, false, false)
    );
}

fn to_send_of_run(run: &Kept<'_>) -> Vec<(SdkAccountId, ToSendKinds)> {
    run.messenger.contacts_to_send().unwrap()
}

#[tokio::test]
async fn a_contact_with_a_kept_text_is_listed_after_a_reopen() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let parts = (node.mesh.clone(), Arc::clone(&node.directory));
    {
        let mut run = Kept::stored(&alice, &bob, node, clock.clone()).await;
        run.down();
        run.send(b"to bob").await.unwrap();
    }

    alice.restart();

    let listed = to_send_of(&alice, &parts, &clock);
    assert_eq!(listed.len(), 1);
    assert_eq!(
        (
            listed[0].1.queued(),
            listed[0].1.kept(),
            listed[0].1.awaiting_ack()
        ),
        (false, true, false)
    );
}

#[tokio::test]
async fn a_contact_with_a_copy_awaiting_its_acknowledgement_is_listed_after_a_reopen() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let parts = (node.mesh.clone(), Arc::clone(&node.directory));
    {
        let mut run = Kept::stored(&alice, &bob, node, clock.clone()).await;
        let sent = run.send(b"to bob").await.unwrap();
        assert!(matches!(sent.devices(), [(_, Delivery::Intro)]), "{sent:?}");
    }

    alice.restart();

    let listed = to_send_of(&alice, &parts, &clock);
    assert_eq!(listed.len(), 1);
    assert_eq!(
        (
            listed[0].1.queued(),
            listed[0].1.kept(),
            listed[0].1.awaiting_ack()
        ),
        (false, false, true)
    );
}

#[tokio::test]
async fn the_list_of_contacts_to_send_asks_no_node() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock.clone()).await;
    run.down();
    run.send(b"to bob").await.unwrap();
    let requests = run.requests();

    let listed = run.messenger.contacts_to_send().unwrap();

    assert_eq!(listed.len(), 1);
    assert_eq!(
        run.requests(),
        requests,
        "no node and no directory was asked"
    );
}
