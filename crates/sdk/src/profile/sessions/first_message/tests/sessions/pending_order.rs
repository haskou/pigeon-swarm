// SPDX-License-Identifier: AGPL-3.0-only
//! The kept texts of a device with several devices and several texts (ADR 0021 section 2.6.2,
//! "Pending"): one text per active device with its own id, each sealed once in the transaction of
//! its device's session commit, the order of the texts of a device, the rollback of a move that
//! cannot be stored, and the drop of everything when this device is removed.

use std::sync::Arc;

use pigeon_core::{
    history::charge::Scope,
    outbox::{
        MAX_QUEUED_HEADER_BYTES, MAX_QUEUED_VALUE_BYTES,
        settings::{OutboxSettings, OutboxValues},
        state::{DeliveryState as CoreState, DropReason, Trigger},
    },
    payload::BlobSource,
};
use pigeon_store::error::{HistoryError, StoreError};

use super::{
    confirmation::{alices_devices, alices_list},
    history::{OneNode, fill_to_the_conversation_bound},
    outbox_paths::{DENIED, keep_grant_of, roles, set_before_directory, set_before_outbound},
    outbox_resend::{card_at, refusal, texts_of},
    pending_scene::{Kept, both_devices_list, parties, remove_own_device, start, two_devices},
    revoked_support::key_of,
    send_conflict::OtherHandle,
    sender_time::open_and_read_times,
    *,
};
use pigeon_crypto::log_forms::Watched;

use crate::{
    DeliveryState, FailedReason, Messenger,
    error::{IntroSendError, TransportError},
    faulty::{FaultPlan, Faulty, Op, Rule},
    hook_slot::{self, Hook, HookSlot},
    messenger::Delivery,
    profile::{
        CopyRoute, HistoryWriteError, QueueCopy, history::fault_hook, tests::log_capture::Capture,
    },
};

const WAIT: std::time::Duration = std::time::Duration::from_hours(1);

fn address_of(party: &Party) -> SessionRecordAddress {
    SessionRecordAddress::of(&party.remote()).unwrap()
}

#[tokio::test]
async fn each_device_gets_its_own_kept_text_and_each_is_sealed_once() {
    let clock = start();
    let (alice, bob, second, node, second_directory) = two_devices(&clock).await;
    let run = Kept::stored(&alice, &bob, node, clock);
    let mut run = run.await;
    run.down();

    let sent = run.send(b"to bob").await.unwrap();

    let ids: Vec<_> = sent.copies().iter().map(|copy| copy.id).collect();
    assert_eq!(ids.len(), 2, "one copy per active device");
    assert_ne!(ids[0], ids[1], "each with its own id");
    assert_eq!(run.pending_names().len(), 2);
    assert_eq!(
        texts_of(&alice, &bob).len(),
        1,
        "the history row is written once"
    );
    // Device 1 is sealed by the first drain; device 2 meets a node that stops answering.
    run.up();
    run.directory_budget
        .store(2, std::sync::atomic::Ordering::SeqCst);
    let first = run.resend().await.unwrap();
    let row_one = alice.row_for(&bob);
    assert_eq!((first.sent(), first.still_queued()), (1, 1), "{first:?}");
    assert_eq!(run.state(&ids[0]), Some(DeliveryState::Sent));
    assert_eq!(run.state(&ids[1]), Some(DeliveryState::Pending));
    assert!(row_one.is_some());
    assert_eq!(alice.row_for(&second), None);

    // The next drain seals device 2 only.
    run.directory_budget
        .store(usize::MAX, std::sync::atomic::Ordering::SeqCst);
    run.swap_directory(second_directory);
    run.pass(WAIT);
    let next = run.resend().await.unwrap();

    assert_eq!(next.sent(), 1, "{next:?}");
    assert_eq!(run.state(&ids[1]), Some(DeliveryState::Sent));
    assert_eq!(alice.row_for(&bob), row_one, "device 1 was sealed once");
    assert!(alice.row_for(&second).is_some());
    assert_eq!(run.pending_names().len(), 0);
    let intros = run.mesh.stored_intros();
    assert_eq!(intros.len(), 2);
    // Every copy of the send carries the time of its history row.
    let row_time = alice
        .profile
        .history_page(&bob.account_id(), None, 10)
        .unwrap()
        .messages()[0]
        .time_ms();
    for (intro, device) in intros.iter().zip([&bob, &second]) {
        assert_eq!(
            open_and_read_times(device, &intro.blob, BlobSource::IntroQueue),
            [Some(row_time)]
        );
    }
}

#[tokio::test]
async fn a_device_that_fails_in_a_live_send_is_kept_with_the_row_of_the_device_that_did_not() {
    let clock = start();
    let (alice, bob, _second, node, _directory) = two_devices(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    // The resolution and the seal of device 1 connect; device 2 finds no node.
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
    assert_eq!(sent.copies().len(), 2);
    assert_eq!(run.pending_names().len(), 1);
    assert_eq!(texts_of(&alice, &bob).len(), 1, "no second row");
    assert_eq!(
        run.state(&sent.copies()[1].id),
        Some(DeliveryState::Pending)
    );
}

#[tokio::test]
async fn a_device_listed_after_the_keep_gets_no_copy() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let second = party_as_device("bob", 3, 2).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.down();
    let kept = run.send(b"to bob").await.unwrap();
    assert_eq!(
        kept.copies().len(),
        1,
        "only device 1 was listed at the keep"
    );
    run.serve(both_devices_list(&bob, &second, FIRST_VERSION + 1))
        .await;
    run.up();

    let report = run.resend().await.unwrap();

    assert_eq!(report.sent(), 1, "{report:?}");
    assert_eq!(
        run.mesh.stored_intros().len(),
        1,
        "nothing is sealed for device 2"
    );
    assert_eq!(alice.row_for(&second), None);
    assert_eq!(run.pending_names().len(), 0);
}

#[tokio::test]
async fn a_move_the_store_refuses_leaves_the_text_kept_and_the_session_unmoved() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.down();
    let id = run.send(b"to bob").await.unwrap().copies()[0].id;
    run.up();
    // The byte cap is full of the copies of a device nobody lists: no queued copy fits.
    let full = OutboxSettings::new(OutboxValues {
        bytes: 16 * MAX_QUEUED_VALUE_BYTES as u64,
        ..OutboxValues::default()
    })
    .unwrap();
    alice.profile.set_outbox_settings(full);
    let unlisted = party_as_device("bob", 3, 2).await;
    for _ in 0..16 {
        let filler = QueueCopy::fresh(CopyRoute::Mailbox {
            network: b"public".to_vec(),
        });
        alice
            .profile
            .queue_copy_for_tests(
                &unlisted.remote(),
                &filler,
                &vec![7; MAX_QUEUED_VALUE_BYTES - MAX_QUEUED_HEADER_BYTES],
                alice.profile.outbox_now().unwrap(),
            )
            .unwrap();
    }

    let refused = run.resend().await.unwrap();

    assert_eq!(
        (refused.sent(), refused.still_queued()),
        (0, 1),
        "{refused:?}"
    );
    assert_eq!(run.state(&id), Some(DeliveryState::Pending));
    assert_eq!(alice.row_for(&bob), None, "the ratchet did not move");
    assert!(
        alice
            .profile
            .queue_head(&address_of(&bob), &OwnMailboxes::unread(b"public"))
            .unwrap()
            .is_none()
    );
    // The room comes back: the text is sealed at the next try.
    alice.profile.set_outbox_settings(OutboxSettings::default());
    run.pass(WAIT);
    let sealed = run.resend().await.unwrap();
    assert_eq!(sealed.sent(), 1);
    assert_eq!(run.state(&id), Some(DeliveryState::Sent));
}

#[tokio::test]
async fn texts_kept_behind_a_queued_copy_go_after_it_and_in_the_order_they_were_sent() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    node.mesh.answer_intros([refusal()]);
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    let first = run.send(b"first").await.unwrap();
    assert!(
        matches!(first.devices(), [(_, Delivery::Queued)]),
        "{first:?}"
    );
    run.down();
    let second = run.send(b"second").await.unwrap().copies()[0].id;
    let third = run.send(b"third").await.unwrap().copies()[0].id;
    assert_eq!(run.pending_names().len(), 2);
    run.up();
    run.mesh
        .answer_intros([refusal(), refusal(), refusal(), refusal()]);

    run.resend().await.unwrap();

    assert_eq!(run.pending_names().len(), 0);
    let (address, device) = (address_of(&bob), bob.remote());
    let mut order = Vec::new();
    while let Some(head) = alice
        .profile
        .queue_head(&address, &OwnMailboxes::unread(b"public"))
        .unwrap()
    {
        order.push(*head.id());
        assert!(order.len() <= 3, "an ended copy leaves the queue");
        alice
            .profile
            .end_queued_copy(&device, head.id(), Trigger::NodeAccepted)
            .unwrap();
    }
    assert_eq!(
        order,
        [
            first.copies()[0].id.to_core(),
            second.to_core(),
            third.to_core()
        ]
    );
}

#[tokio::test]
async fn a_removed_device_drops_every_kept_queued_and_awaiting_copy_and_asks_no_node() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let carol = party("carol", 3).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    let taken = run.send(b"taken").await.unwrap().copies()[0].id;
    run.down();
    let kept = run.send(b"kept").await.unwrap().copies()[0].id;
    let now = alice.profile.outbox_now().unwrap();
    let queued = QueueCopy::fresh(CopyRoute::Mailbox {
        network: b"public".to_vec(),
    });
    alice
        .profile
        .queue_copy_for_tests(&bob.remote(), &queued, &[7; 100], now)
        .unwrap();
    let strangers = QueueCopy::fresh(CopyRoute::Mailbox {
        network: b"public".to_vec(),
    });
    alice
        .profile
        .queue_copy_for_tests(&carol.remote(), &strangers, &[7; 100], now)
        .unwrap();
    let rows = texts_of(&alice, &bob);
    let requests = run.requests();

    remove_own_device(&alice);

    // No send and no resend ran: the observation of the removal drops them.
    for (id, end) in [
        (&taken, CoreState::Sent),
        (
            &kept,
            CoreState::Dropped(DropReason::OwnDeviceRemovedUnsent),
        ),
    ] {
        assert_eq!(run.core(id), Some(end), "pending and awaiting copies");
    }
    for (device, id) in [(bob.remote(), queued.id), (carol.remote(), strangers.id)] {
        assert_eq!(
            alice
                .profile
                .queue_state(&SessionRecordAddress::of(&device).unwrap(), &id)
                .unwrap(),
            Some(CoreState::Dropped(DropReason::OwnDeviceRemovedQueued)),
            "queued copies of both accounts"
        );
    }
    assert!(!alice.profile.queues_account(&bob.account_id()).unwrap());
    assert!(!alice.profile.queues_account(&carol.account_id()).unwrap());
    assert_eq!(texts_of(&alice, &bob), rows, "the history rows stay");

    // The next resend is refused, and it drops a copy that is there all the same.
    let late = QueueCopy::fresh(CopyRoute::Mailbox {
        network: b"public".to_vec(),
    });
    alice
        .profile
        .queue_copy_for_tests(&bob.remote(), &late, &[7; 100], now)
        .unwrap();
    assert_eq!(run.resend().await, Err(SdkError::OwnDeviceRemoved));
    assert_eq!(
        alice
            .profile
            .queue_state(&address_of(&bob), &late.id)
            .unwrap(),
        Some(CoreState::Dropped(DropReason::OwnDeviceRemovedQueued))
    );
    assert_eq!(run.requests(), requests, "no node was asked");
}

/// Another handle of the profile of `alice` that learns, at the call number `at` of the hook, that
/// this device was removed.
pub(super) fn removal_at(alice: &Party, bob: &Party, at: usize) -> impl FnMut() + 'static {
    alice
        .profile
        .keep_created_records(
            &alice.account_id(),
            &alice.identity_doc,
            &alice.device_list,
            &crate::identity::AccountCreation::for_tests(),
        )
        .unwrap();
    let mut devices = alices_devices(alice);
    devices
        .add(
            DeviceId::new(2).unwrap(),
            pigeon_crypto::mothers::device_auth_public_key(),
        )
        .unwrap();
    devices.revoke(&key_of(alice)).unwrap();
    let list = alices_list(alice, FIRST_VERSION + 1, &devices);
    let (account, keys) = (alice.account_id(), alice.account.keys().unwrap().clone());
    let other = OtherHandle::of(alice, bob);
    let mut calls = 0;
    move || {
        calls += 1;
        if calls == at {
            other
                .profile
                .observe_received_own_list(&account, &keys, &list)
                .unwrap();
        }
    }
}

/// Alice sends Bob, who has one device, a text: `dials` connections to a directory open, and the
/// next one fails while the removal of her device is stored.
async fn assert_a_removal_keeps_nothing_after(dials: usize) {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.directory_budget
        .store(dials, std::sync::atomic::Ordering::SeqCst);
    let hook = set_before_directory(removal_at(&alice, &bob, dials + 1));

    let refused = run.send(b"to bob").await;
    drop(hook);

    assert_eq!(refused.err(), Some(SdkError::OwnDeviceRemoved));
    assert_eq!(run.pending_names().len(), 0);
    assert_eq!(texts_of(&alice, &bob).len(), 0);
}

#[tokio::test]
async fn a_removal_stored_while_the_list_is_fetched_keeps_nothing_of_the_text() {
    assert_a_removal_keeps_nothing_after(0).await;
}

#[tokio::test]
async fn a_removal_stored_while_the_only_device_is_routed_keeps_nothing_of_the_text() {
    assert_a_removal_keeps_nothing_after(1).await;
}

#[tokio::test]
async fn a_removal_stored_while_the_second_device_is_routed_keeps_no_text_for_it() {
    let clock = start();
    let (alice, bob, _second, node, _directory) = two_devices(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.directory_budget
        .store(2, std::sync::atomic::Ordering::SeqCst);
    let hook = set_before_directory(removal_at(&alice, &bob, 3));

    let sent = run.send(b"to bob").await.unwrap();
    drop(hook);

    assert!(
        matches!(
            sent.devices(),
            [
                (_, Delivery::Intro),
                (_, Delivery::Failed(SdkError::OwnDeviceRemoved))
            ]
        ),
        "{sent:?}"
    );
    assert_eq!(run.pending_names().len(), 0);
    assert_eq!(sent.copies().len(), 1);
    assert_eq!(
        run.core(&sent.copies()[0].id),
        Some(CoreState::Sent),
        "the copy a node took before the removal was learned"
    );
}

/// The text a resend hands over when this device learns its removal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Resent {
    /// Kept, never sealed.
    Kept,
    /// Taken by a node, with no acknowledgement for so long that it is sealed again.
    Unanswered,
    /// Sealed for the mailbox of a held grant.
    ForTheGrant,
    /// The same, and the node refuses the grant, so it is sealed for the intro queue.
    WithARefusedGrant,
}

/// The removal is no failure of a node, after which the text would wait for its next try.
#[tokio::test]
async fn a_resend_answers_with_the_removal_that_is_stored_while_it_dials() {
    use Resent::{ForTheGrant, Kept as KeptText, Unanswered, WithARefusedGrant};
    for (resent, dial) in [
        (KeptText, 1),
        (Unanswered, 1),
        (ForTheGrant, 1),
        (WithARefusedGrant, 2),
    ] {
        let clock = start();
        let (alice, bob, node) = parties(&clock).await;
        let mut run = Kept::stored(&alice, &bob, node, clock).await;
        if resent == KeptText {
            run.down();
        }
        if matches!(resent, ForTheGrant | WithARefusedGrant) {
            keep_grant_of(&alice, &bob);
            run.mesh
                .answer_puts([Err(TransportError::TimedOut), Err(DENIED)]);
        }
        run.send(b"to bob").await.unwrap();
        run.up();
        run.pass(alice.profile.outbox_settings().reseal_wait());
        let taken = (run.mesh.intro_attempts(), run.mesh.all_put_attempts());
        let hook = set_before_outbound(removal_at(&alice, &bob, dial));

        let answer = run.resend().await;
        drop(hook);

        assert_eq!(answer.err(), Some(SdkError::OwnDeviceRemoved), "{resent:?}");
        let refused_puts = usize::from(resent == WithARefusedGrant);
        assert_eq!(
            (run.mesh.intro_attempts(), run.mesh.all_put_attempts()),
            (taken.0, taken.1 + refused_puts),
            "{resent:?}: no node is handed the text"
        );
    }
}

thread_local! {
    /// What runs when a node is handed an intro blob, before it takes it.
    pub(super) static AT_THE_INTRO: HookSlot<Hook> = const { hook_slot::empty() };
}

/// `node`, which runs the armed [`AT_THE_INTRO`] at each intro blob it is handed.
pub(super) fn watched_at_the_intro(node: OneNode) -> Faulty<OneNode> {
    let hook = Rule::on(Op::SendIntro).runs(Arc::new(|| {
        hook_slot::run(&AT_THE_INTRO, |hook| hook());
    }));
    Faulty::new(node, FaultPlan::new([hook]))
}

#[tokio::test]
async fn a_removal_stored_while_a_node_is_handed_a_copy_ends_it_and_the_late_answer_moves_nothing()
{
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(
        watched_at_the_intro(node),
        &alice.profile,
        Arc::new(clock.wall_clock()),
    )
    .unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
    let hook = hook_slot::arm(&AT_THE_INTRO, Box::new(removal_at(&alice, &bob, 1)));

    let sent = messenger
        .send(&mut inbox, &card_at(&bob, 1), &network, b"to bob")
        .await
        .unwrap();
    drop(hook);

    assert_eq!(mesh.stored_intros().len(), 1, "the node took the copy");
    assert_eq!(
        alice
            .profile
            .copy_state(&sent.copies()[0].id.to_core())
            .unwrap(),
        Some(CoreState::Dropped(DropReason::OwnDeviceRemovedQueued))
    );
}

#[tokio::test]
async fn a_text_behind_a_copy_reports_the_removal_that_is_stored_while_either_is_handed_over() {
    let queued = CoreState::Dropped(DropReason::OwnDeviceRemovedQueued);
    // The removal is stored while the copy ahead is handed over, then while the new text is.
    for (handed, ahead_ends) in [(1, queued), (2, CoreState::Sent)] {
        let clock = start();
        let (alice, bob, node) = parties(&clock).await;
        let mesh = node.mesh.clone();
        mesh.answer_intros([refusal()]);
        let messenger = Messenger::new(
            watched_at_the_intro(node),
            &alice.profile,
            Arc::new(clock.wall_clock()),
        )
        .unwrap();
        let network = SdkNetworkId::from_proto(public());
        let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
        let card = card_at(&bob, 1);
        let ahead = messenger.send(&mut inbox, &card, &network, b"ahead").await;
        let ahead = ahead.unwrap();
        assert!(
            matches!(ahead.devices(), [(_, Delivery::Queued)]),
            "{ahead:?}"
        );
        let hook = hook_slot::arm(&AT_THE_INTRO, Box::new(removal_at(&alice, &bob, handed)));

        let behind = messenger.send(&mut inbox, &card, &network, b"behind").await;
        drop(hook);

        let behind = behind.unwrap();
        assert!(
            matches!(
                behind.devices(),
                [(_, Delivery::Failed(SdkError::OwnDeviceRemoved))]
            ),
            "handed over {handed}: {behind:?}"
        );
        assert_eq!(mesh.stored_intros().len(), handed);
        for (sent, end) in [(&ahead, ahead_ends), (&behind, queued)] {
            assert_eq!(
                alice
                    .profile
                    .copy_state(&sent.copies()[0].id.to_core())
                    .unwrap(),
                Some(end),
                "handed over {handed}"
            );
        }
    }
}

#[tokio::test]
async fn a_send_from_a_removed_device_keeps_nothing() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    remove_own_device(&alice);
    run.down();

    let refused = run.send(b"to bob").await;

    assert_eq!(refused.unwrap_err(), SdkError::OwnDeviceRemoved);
    assert_eq!(run.pending_names().len(), 0);
    assert_eq!(texts_of(&alice, &bob).len(), 0);
}

#[tokio::test]
async fn the_kept_row_holds_no_text() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.down();
    let text = b"a planted text that must stay in the history row";

    run.send(text).await.unwrap();

    let name = &run.pending_names()[0];
    let value = alice.profile.database.get(name).unwrap().unwrap();
    assert!(
        !value.windows(text.len()).any(|window| window == text),
        "the pending value holds no text"
    );
    assert!(value.len() <= 297, "{} bytes", value.len());
}

#[tokio::test]
async fn a_send_that_would_pass_a_history_bound_keeps_nothing_and_asks_no_node() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    fill_to_the_conversation_bound(&alice, &bob);
    let held = texts_of(&alice, &bob).len();
    run.down();
    let requests = run.requests();

    let refused = run.send(b"one more").await;

    assert_eq!(
        refused.unwrap_err(),
        SdkError::HistoryWrite(HistoryWriteError::ConversationFull)
    );
    assert_eq!(run.pending_names().len(), 0);
    assert_eq!(run.requests(), requests);
    assert_eq!(texts_of(&alice, &bob).len(), held, "nothing was written");
}

#[tokio::test]
async fn a_bound_met_in_the_transaction_of_the_keep_keeps_nothing_and_writes_no_row() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.down();
    // The read-only check passes: the bound is met where the row is written.
    let _full = fault_hook::set(|| {
        Err(StoreError::History(HistoryError::HistoryFull(
            Scope::Profile,
        )))
    });

    let refused = run.send(b"to bob").await;

    assert_eq!(
        refused.unwrap_err(),
        SdkError::HistoryWrite(HistoryWriteError::ProfileFull)
    );
    assert_eq!(run.pending_names().len(), 0);
    assert_eq!(texts_of(&alice, &bob).len(), 0);
}

#[tokio::test]
async fn a_second_device_kept_as_pending_adds_only_its_entry_of_the_pointer_to_the_charge() {
    let clock = start();
    let (alice_one, bob_one, node_one) = parties(&clock).await;
    let mut single = Kept::stored(&alice_one, &bob_one, node_one, clock.clone()).await;
    single.down();
    single.send(b"to bob").await.unwrap();
    let charged_one = alice_one
        .profile
        .history_usage(&bob_one.account_id())
        .unwrap()
        .conversation_charged();
    let (alice, bob, _second, node, _directory) = two_devices(&clock).await;
    let mut both = Kept::stored(&alice, &bob, node, clock).await;
    both.down();

    let sent = both.send(b"to bob").await.unwrap();

    assert_eq!(sent.copies().len(), 2);
    let charged = alice
        .profile
        .history_usage(&bob.account_id())
        .unwrap()
        .conversation_charged();
    assert_eq!(
        charged,
        charged_one + 17,
        "the row is charged once, with the pointer at the size of the send: one entry more"
    );
}

#[tokio::test]
async fn a_kept_text_that_can_move_goes_before_the_text_sent_after_it() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.down();
    let first = run.send(b"first").await.unwrap().copies()[0].id;
    run.up();

    let second = run.send(b"second").await.unwrap();

    assert!(
        matches!(second.devices(), [(_, Delivery::Intro)]),
        "{second:?}"
    );
    assert_eq!(run.state(&first), Some(DeliveryState::Sent));
    assert_eq!(run.state(&second.copies()[0].id), Some(DeliveryState::Sent));
    assert_eq!(run.pending_names().len(), 0);
    assert_eq!(run.mesh.stored_intros().len(), 2);
}

#[tokio::test]
async fn a_text_sent_behind_a_kept_one_that_cannot_move_yet_is_kept_behind_it() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.down();
    let first = run.send(b"first").await.unwrap().copies()[0].id;
    run.up();
    // The list of the second send is served; the bundle for the seal of the first is not.
    run.directory_budget
        .store(1, std::sync::atomic::Ordering::SeqCst);

    let second = run.send(b"second").await.unwrap();

    assert!(
        matches!(second.devices(), [(_, Delivery::Queued)]),
        "{second:?}"
    );
    let second = second.copies()[0].id;
    assert_eq!(run.state(&first), Some(DeliveryState::Pending));
    assert_eq!(run.state(&second), Some(DeliveryState::Pending));
    assert_eq!(run.mesh.intro_attempts(), 0, "nothing overtook the first");
    run.directory_budget
        .store(usize::MAX, std::sync::atomic::Ordering::SeqCst);
    run.pass(WAIT);

    let sealed = run.resend().await.unwrap();

    assert_eq!(sealed.sent(), 2, "{sealed:?}");
    assert_eq!(run.state(&first), Some(DeliveryState::Sent));
    assert_eq!(run.state(&second), Some(DeliveryState::Sent));
}

#[tokio::test]
async fn a_kept_text_every_node_refuses_for_good_ends_as_failed_and_is_counted() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.down();
    let id = run.send(b"to bob").await.unwrap().copies()[0].id;
    run.up();
    run.mesh.answer_intros([Err(IntroSendError::PutRefused)]);

    let report = run.resend().await.unwrap();

    assert_eq!((report.failed(), report.sent()), (1, 0), "{report:?}");
    assert_eq!(
        run.state(&id),
        Some(DeliveryState::Failed(FailedReason::Unreachable))
    );
    assert_eq!(run.pending_names().len(), 0);
}

#[tokio::test]
async fn no_log_line_names_a_kept_text_its_id_its_address_or_its_network() {
    let capture = Capture::install();
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    let planted = "a planted text that no log may print";
    run.down();
    let kept = run.send(planted.as_bytes()).await.unwrap();
    let id = kept.copies()[0].id.to_core();
    // The drain moves it, the removal of this device wipes what is left, a send is refused.
    run.up();
    run.resend().await.unwrap();
    let second = run.send(b"second planted text").await.unwrap();
    remove_own_device(&alice);
    let refused = run.resend().await;
    assert_eq!(refused.unwrap_err(), SdkError::OwnDeviceRemoved);
    let watched = [
        Watched::text("text", planted),
        Watched::text("second text", "second planted text"),
        Watched::bytes("id", id.as_bytes()),
        Watched::bytes("second id", second.copies()[0].id.to_core().as_bytes()),
        Watched::text("address", address_of(&bob).as_str()),
        Watched::text("network", "public"),
    ];

    capture.assert_prints_none_of(&watched);

    // The control: the capture sees a line that does print the text.
    tracing::warn!(text = planted, "control line");
    assert!(
        !capture.leaks(&watched).is_empty(),
        "the capture reads what the product logs"
    );
}
