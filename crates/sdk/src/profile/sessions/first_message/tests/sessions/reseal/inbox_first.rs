// SPDX-License-Identifier: AGPL-3.0-only
//! The inbox comes first (ADR 0021 section 2.6.2): a copy that a node took is sealed again, or
//! ended because nothing acknowledged it, only after the own mailbox was read to empty at that
//! moment. Until then it stays sent and the report counts it. The acknowledgement in the mailbox
//! is the real one, sealed by the device of the contact.

use pigeon_core::payload::{BlobSource, SizeClass};
use pigeon_proto::mailbox_v1::limits::MAX_GET_BLOBS;

use super::super::{
    outbox_paths::PostMode,
    pending_scene::{Kept, remove_own_device, two_devices},
};
use super::*;
use crate::{
    messenger::OutboxCap,
    profile::devices::grants::send::{PeerDevice, SendContent},
};

pub(super) const AGE_LIMIT: Duration = Duration::from_hours(7 * 24);

/// Takes the directory that serves the records of `alice`: what Bob's device seals for her with.
pub(super) fn records_of(alice: &mut Party) -> DirectoryClient<MemoryDirectory> {
    std::mem::replace(
        &mut alice.served,
        DirectoryClient::new(MemoryDirectory::default()),
    )
}

/// The acknowledgement of the copy of `run`, sealed by Bob's device after it read the text.
pub(super) async fn acknowledgement(
    run: &Scene<'_>,
    bob: &Party,
    records: &mut DirectoryClient<MemoryDirectory>,
) -> Vec<u8> {
    let intro = run.mesh.stored_intros().remove(0);
    bob.profile
        .inbox(clock())
        .open_handing(&bob.account, &intro.blob, BlobSource::IntroQueue)
        .unwrap();
    let public = public();
    bob.profile
        .seal_content_for_device(
            &bob.profile.device_account().unwrap(),
            records,
            PeerDevice {
                peer: &run.alice.account_id(),
                device_id: run.alice.account.device_id(),
            },
            &SendContent::ack(run.id.to_core(), &public, SizeClass::MailboxPut),
            clock(),
            None,
        )
        .await
        .unwrap()
}

/// `count` distinct blobs that can never open.
fn junk(count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|n| vec![u8::try_from(n).unwrap(); 40])
        .collect()
}

impl Scene<'_> {
    pub(super) fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    /// Polls the inbox until it gives nothing.
    pub(super) async fn read_to_empty(&mut self) {
        for _ in 0..100 {
            if self.inbox.poll().await.unwrap().is_none() {
                return;
            }
        }
        panic!("the inbox gives no end");
    }

    /// A resend that neither ends nor seals again the one copy that is due.
    async fn resend_that_waits(&mut self) {
        let (intros, core) = (self.intros(), self.core());

        let report = self.resend().await;

        assert_eq!(counts(&report), (0, 0, 0, 0));
        assert_eq!(report.waiting_for_inbox(), 1);
        assert_eq!((report.to_send(), report.awaiting_ack()), (0, 1));
        assert_eq!(self.intros(), intros, "nothing was sealed again");
        assert_eq!(self.core(), core);
        assert_eq!(self.state(), Some(DeliveryState::Sent));
    }
}

#[tokio::test]
async fn an_acknowledgement_in_the_mailbox_wins_over_the_age_limit() {
    let time = start();
    let (mut alice, bob, node) = parties(&time).await;
    let mut records = records_of(&mut alice);
    let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
    let ack = acknowledgement(&run, &bob, &mut records).await;
    run.post.hold(vec![ack]);
    run.pass(AGE_LIMIT + Duration::from_hours(24));

    run.resend_that_waits().await;

    run.read_to_empty().await;
    assert_eq!(run.state(), Some(DeliveryState::Acknowledged));
    let after = run.resend().await;
    assert_eq!((after.waiting_for_inbox(), after.failed()), (0, 0));
    assert_eq!(run.state(), Some(DeliveryState::Acknowledged));
}

#[tokio::test]
async fn a_copy_past_its_wait_is_not_sealed_again_before_the_inbox_was_read() {
    let time = start();
    let (mut alice, bob, node) = parties(&time).await;
    let mut records = records_of(&mut alice);
    let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
    let ack = acknowledgement(&run, &bob, &mut records).await;
    run.post.hold(vec![ack]);
    run.pass(WAIT);

    run.resend_that_waits().await;

    run.read_to_empty().await;
    run.resend().await;
    assert_eq!(run.intros(), 1, "the text was acknowledged: no second seal");
    assert_eq!(run.state(), Some(DeliveryState::Acknowledged));
}

#[tokio::test]
async fn a_read_that_failed_or_was_cut_is_no_empty_read() {
    let time = start();
    let (alice, bob, node) = parties(&time).await;
    let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
    run.pass(WAIT);
    run.post.set_mode(PostMode::Refuses);

    run.resend_that_waits().await;

    assert!(
        run.inbox.last_mailbox_error().is_some(),
        "the failure of the look stays visible"
    );
    run.post.set_mode(PostMode::Hangs);
    let reads = run.reads();
    tokio::select! {
        biased;
        report = run.resend() => panic!("the look never ends: {report:?}"),
        () = std::future::ready(()) => {}
    }
    assert_eq!(run.reads(), reads + 1, "the look had begun");
    assert_eq!(run.core(), AWAITING_FIRST, "a cut look writes nothing");
    run.post.set_mode(PostMode::Refuses);
    run.resend_that_waits().await;

    run.post.set_mode(PostMode::Answers);
    let report = run.resend().await;
    assert_eq!((report.sent(), report.waiting_for_inbox()), (1, 0));
    assert!(run.inbox.last_mailbox_error().is_none());
}

#[tokio::test]
async fn after_an_empty_read_the_copy_ends_as_before() {
    let time = start();
    let (alice, bob, node) = parties(&time).await;
    let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
    // The node still serves blobs, and the receiver has handled every one.
    run.post.hold(junk(2));
    run.read_to_empty().await;
    run.pass(AGE_LIMIT);

    let report = run.resend().await;

    assert_eq!(counts(&report), (0, 0, 1, 0));
    assert_eq!(report.waiting_for_inbox(), 0);
    assert_eq!(run.core(), Some(failed(FailureReason::Expired)));
}

#[tokio::test]
async fn a_full_page_is_no_empty_read() {
    let time = start();
    let (alice, bob, node) = parties(&time).await;
    let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
    run.post.hold(junk(MAX_GET_BLOBS));
    run.read_to_empty().await;
    run.pass(AGE_LIMIT);

    run.resend_that_waits().await;

    run.post.hold(junk(MAX_GET_BLOBS - 1));
    assert_eq!(counts(&run.resend().await), (0, 0, 1, 0));
}

#[tokio::test]
async fn an_acknowledgement_that_lands_during_a_sleep_wins() {
    let time = start();
    let (mut alice, bob, node) = parties(&time).await;
    let mut records = records_of(&mut alice);
    let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
    let ack = acknowledgement(&run, &bob, &mut records).await;
    run.pass(WAIT);
    // The mailbox is read to empty with the copy due, and then the device sleeps.
    run.read_to_empty().await;
    run.pass(Duration::from_hours(5 * 24));
    run.post.hold(vec![ack]);

    run.resend_that_waits().await;

    run.read_to_empty().await;
    assert_eq!(run.state(), Some(DeliveryState::Acknowledged));
}

#[tokio::test]
async fn a_drain_with_no_due_copy_reads_no_mailbox() {
    let time = start();
    let (alice, bob, node) = parties(&time).await;
    let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
    run.pass(WAIT.checked_sub(Duration::from_secs(1)).unwrap());
    let reads = run.reads();

    run.resend().await;

    assert_eq!(run.reads(), reads);
    run.pass(Duration::from_secs(1));
    run.resend().await;
    assert_eq!(run.reads(), reads + 1, "the copy is due now");
}

#[tokio::test]
async fn a_drain_with_many_due_copies_reads_the_mailbox_once() {
    let time = start();
    let (alice, bob, node) = parties(&time).await;
    let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
    for text in [b"second", b"third."] {
        run.messenger
            .send(&mut run.inbox, &run.card, &run.network, text)
            .await
            .unwrap();
    }
    run.pass(WAIT);
    let reads = run.reads();

    let report = run.resend().await;

    assert_eq!(report.sent(), 3);
    assert_eq!(run.reads(), reads + 1);
}

#[tokio::test]
async fn copies_that_wait_for_the_inbox_cost_one_read_of_each_row_whatever_the_devices() {
    let time = start();
    let (alice, bob, _second, node, second_directory) = two_devices(&time).await;
    let mut run = Kept::stored(&alice, &bob, node, time.clone()).await;
    run.directory_budget.store(2, Ordering::SeqCst);
    run.send(b"first").await.unwrap();
    run.directory_budget.store(usize::MAX, Ordering::SeqCst);
    run.swap_directory(second_directory);
    run.pass(Duration::from_hours(1));
    run.resend().await.unwrap();
    run.send(b"second").await.unwrap();
    // Nobody reads the mailbox of a second network, so no copy ends in this drain.
    let second = SdkNetworkId::from_proto(network(b"second"));
    let _unread = run
        .messenger
        .publish_inbox(&second, &roles())
        .await
        .unwrap();
    run.pass(WAIT);
    let rows = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&rows);
    let _counted = fault_hook::on_sent_read(move |index| seen.lock().unwrap().push(index));

    let report = run.resend().await.unwrap();

    assert_eq!((report.waiting_for_inbox(), report.awaiting_ack()), (4, 4));
    // The copies of a device are listed by their random ids, so either text may be read first.
    let mut read = rows.lock().unwrap().clone();
    read.sort_unstable();
    assert_eq!(read, [0, 1], "two texts, two devices");
}

#[tokio::test]
async fn a_failed_look_still_sends_the_queued_copies() {
    let time = start();
    let (alice, bob, node) = parties(&time).await;
    let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
    run.mesh.answer_intros([refusal()]);
    let queued = run
        .messenger
        .send(&mut run.inbox, &run.card, &run.network, b"queued")
        .await
        .unwrap();
    assert!(matches!(queued.devices(), [(_, Delivery::Queued)]));
    run.pass(WAIT);
    run.post.set_mode(PostMode::Refuses);

    let report = run.resend().await;

    assert_eq!((report.sent(), report.waiting_for_inbox()), (1, 1));
    assert_eq!(
        run.messenger.outbox_state(&queued.copies()[0].id).unwrap(),
        Some(DeliveryState::Sent)
    );
    assert_eq!(run.core(), AWAITING_FIRST);
}

#[tokio::test]
async fn a_queued_first_copy_past_its_age_ends_without_a_look() {
    let time = start();
    let (mut alice, bob, node) = parties(&time).await;
    let mut records = records_of(&mut alice);
    let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
    let ack = acknowledgement(&run, &bob, &mut records).await;
    run.post.hold(vec![ack]);
    run.read_to_empty().await;
    run.mesh.answer_intros([refusal()]);
    let queued = run
        .messenger
        .send(&mut run.inbox, &run.card, &run.network, b"queued")
        .await
        .unwrap();
    assert!(matches!(queued.devices(), [(_, Delivery::Queued)]));
    run.pass(AGE_LIMIT);
    run.post.set_mode(PostMode::Refuses);
    let reads = run.reads();

    let report = run.resend().await;

    assert_eq!((report.failed(), report.waiting_for_inbox()), (1, 0));
    assert_eq!(
        run.messenger.outbox_state(&queued.copies()[0].id).unwrap(),
        Some(DeliveryState::Failed(FailedReason::Expired))
    );
    assert_eq!(run.reads(), reads);
}

#[tokio::test]
async fn the_mailbox_of_a_second_network_must_be_read_too() {
    let time = start();
    let (alice, bob, node) = parties(&time).await;
    let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
    let second = SdkNetworkId::from_proto(network(b"second"));
    let mut second_inbox = run
        .messenger
        .publish_inbox(&second, &roles())
        .await
        .unwrap();
    // Read before the copy is due: no proof later.
    assert!(second_inbox.poll().await.unwrap().is_none());
    run.pass(WAIT);

    run.resend_that_waits().await;

    assert!(second_inbox.poll().await.unwrap().is_none());
    run.pass(alice.profile.outbox_settings().max_delay() + Duration::from_secs(1));
    run.resend_that_waits().await;

    assert!(second_inbox.poll().await.unwrap().is_none());
    let report = run.resend().await;
    assert_eq!((report.sent(), report.waiting_for_inbox()), (1, 0));
}

#[tokio::test]
async fn a_removed_device_makes_no_look() {
    let time = start();
    let (alice, bob, node) = parties(&time).await;
    let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
    run.pass(WAIT);
    remove_own_device(&alice);
    let reads = run.reads();

    let refused = run
        .messenger
        .resend_queued(&mut run.inbox, &run.account, &run.card, &run.network)
        .await;

    assert_eq!(refused, Err(SdkError::OwnDeviceRemoved));
    assert_eq!(run.reads(), reads);
}

#[tokio::test]
async fn a_full_awaiting_room_refuses_a_new_text_and_keeps_every_copy() {
    let time = start();
    let (alice, bob, node) = parties(&time).await;
    let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
    alice.profile.set_outbox_settings(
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
    let mut ids = vec![run.id];
    for n in 1..16 {
        let sent = run
            .messenger
            .send(
                &mut run.inbox,
                &run.card,
                &run.network,
                format!("text {n}").as_bytes(),
            )
            .await
            .unwrap();
        ids.push(sent.copies()[0].id);
    }
    run.pass(AGE_LIMIT + WAIT);
    run.post.set_mode(PostMode::Refuses);

    let refused = run
        .messenger
        .send(&mut run.inbox, &run.card, &run.network, b"one too many")
        .await;

    assert!(
        matches!(
            refused,
            Err(SdkError::OutboxFull(OutboxCap::AwaitingAccount))
        ),
        "{refused:?}"
    );
    assert_eq!(run.resend().await.waiting_for_inbox(), 16);
    for id in &ids {
        assert_eq!(
            run.messenger.outbox_state(id).unwrap(),
            Some(DeliveryState::Sent)
        );
    }
}
