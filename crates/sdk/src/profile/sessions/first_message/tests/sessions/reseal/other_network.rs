// SPDX-License-Identifier: AGPL-3.0-only
//! A message never leaves the network it was sent in (ADR 0021 section 2.6.2, "The network of a
//! copy"): a drain of one network asks no node for the texts of another and changes no row of
//! them. What is never drained again ends with no request: at its age limit, and a copy that a node
//! took or that was sealed again only once its mailbox was read. Real profiles, sessions and rows;
//! the node is the mesh double, and it serves both networks.

use super::super::{
    outbox_paths::keep_grant_of,
    pending_scene::{Kept, MAX_AGE},
};
use super::*;
use inbox_first::AGE_LIMIT;

mod acknowledgements;
mod mailboxes;
mod sends;

/// Longer than the longest wait of an address between two tries.
const PAST_THE_WAIT: Duration = Duration::from_hours(1);

/// The rows of the outbox of `owner`.
fn outbox_rows(owner: &Party) -> Vec<(String, Vec<u8>)> {
    let mut rows = every_row_of(owner);
    rows.retain(|(name, _)| name.starts_with("outbox."));
    rows
}

/// Alice keeps the grant of Bob's mailbox in the network named `name`.
fn keep_grant_in(alice: &Party, bob: &Party, name: &[u8]) {
    let sender = bob.remote();
    let networks = [network(name)];
    alice.profile.keep_received_grant(
        &GrantSource {
            held_holder: Some(&sender),
            sender: &sender,
            sender_networks: &networks,
        },
        &grant_in(name),
    );
}

fn timed_out() -> Result<(), TransportError> {
    Err(TransportError::TimedOut)
}

/// The network `second`, in which Alice has an inbox too.
struct Second<'a> {
    network: SdkNetworkId,
    inbox: Inbox<'a>,
}

impl<'a> Scene<'a> {
    async fn second(&self) -> Second<'a> {
        let network = SdkNetworkId::from_proto(network(b"second"));
        let inbox = self.messenger.publish_inbox(&network, &roles()).await;
        Second {
            network,
            inbox: inbox.unwrap(),
        }
    }

    /// A drain of the second network with the same card.
    async fn resend_in(&self, second: &mut Second<'a>) -> ResendReport {
        self.messenger
            .resend_queued(
                &mut second.inbox,
                &self.account,
                &self.card,
                &second.network,
            )
            .await
            .unwrap()
    }

    /// A drain of the second network that asks no node and changes no row of the outbox.
    async fn resend_in_changes_nothing(&self, second: &mut Second<'a>) -> ResendReport {
        let (rows, requests, reads) = (outbox_rows(self.alice), self.requests(), self.reads());

        let report = self.resend_in(second).await;

        assert_eq!(counts(&report), (0, 0, 0, 0));
        assert_eq!(self.requests(), requests, "no node of the contact is asked");
        assert_eq!(self.reads(), reads, "nor the own mailbox");
        assert!(outbox_rows(self.alice) == rows, "no row changed");
        report
    }

    /// Alice sends `text` in the network of the scene, by `Put` or by intro, and no node takes it.
    async fn queue(&mut self, text: &[u8], by_put: bool) -> MessageId {
        if by_put {
            self.mesh.answer_puts([timed_out()]);
        } else {
            self.mesh.answer_intros([refusal()]);
        }
        let sent = self
            .messenger
            .send(&mut self.inbox, &self.card, &self.network, text)
            .await
            .unwrap();
        assert!(matches!(sent.devices(), [(_, Delivery::Queued)]));
        sent.copies()[0].id
    }

    fn state_of(&self, id: &MessageId) -> Option<DeliveryState> {
        self.messenger.outbox_state(id).unwrap()
    }
}

#[tokio::test]
async fn a_queued_copy_of_one_network_is_left_by_the_drain_of_another_and_sent_by_its_own() {
    for by_put in [false, true] {
        let clock = start();
        let (alice, bob, node) = parties(&clock).await;
        let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
        let mut second = run.second().await;
        if by_put {
            keep_grant_of(&alice, &bob);
        }
        let id = run.queue(b"queued", by_put).await;
        keep_grant_in(&alice, &bob, b"second");
        run.pass(PAST_THE_WAIT);

        let report = run.resend_in_changes_nothing(&mut second).await;

        assert_eq!(report.to_send(), 1, "the report counts it as left");
        let (intros, puts) = (run.intros(), run.mesh.all_put_attempts());
        assert_eq!(counts(&run.resend().await), (1, 0, 0, 0), "put: {by_put}");
        assert_eq!(run.state_of(&id), Some(DeliveryState::Sent));
        let taken = (run.intros() - intros, run.mesh.all_put_attempts() - puts);
        assert_eq!(taken, if by_put { (0, 1) } else { (1, 0) });
    }
}

#[tokio::test]
async fn a_kept_text_of_one_network_is_left_by_the_drain_of_another_and_sent_by_its_own() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    let second = SdkNetworkId::from_proto(network(b"second"));
    let mut second_inbox = run
        .messenger
        .publish_inbox(&second, &roles())
        .await
        .unwrap();
    run.down();
    let sent = run.send(b"kept").await.unwrap();
    assert_eq!(run.pending_names().len(), 1);
    run.up();
    run.pass(PAST_THE_WAIT);
    let (rows, requests) = (outbox_rows(&alice), run.requests());

    let report = run
        .messenger
        .resend_queued(&mut second_inbox, &run.account, &run.card, &second)
        .await
        .unwrap();

    assert_eq!((report.sent(), report.still_queued()), (0, 0));
    assert_eq!(report.to_send(), 1, "the report counts it as left");
    assert_eq!(run.requests(), requests, "no node is asked");
    assert!(outbox_rows(&alice) == rows, "no row changed");
    assert_eq!(run.resend().await.unwrap().sent(), 1);
    assert_eq!(run.state(&sent.copies()[0].id), Some(DeliveryState::Sent));
}

#[tokio::test]
async fn a_new_seal_goes_out_only_in_the_drain_of_the_network_of_its_copy() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    let mut second = run.second().await;
    keep_grant_in(&alice, &bob, b"second");
    run.pass(WAIT);
    // Both mailboxes were read to empty since the copy is due: only the network holds it back.
    assert!(run.inbox.poll().await.unwrap().is_none());
    assert!(second.inbox.poll().await.unwrap().is_none());

    let report = run.resend_in_changes_nothing(&mut second).await;

    assert_eq!((report.waiting_for_inbox(), report.awaiting_ack()), (0, 1));
    assert_eq!(run.core(), AWAITING_FIRST);
    let intros = run.intros();
    assert_eq!(counts(&run.resend().await), (1, 0, 0, 0));
    assert_eq!(run.intros(), intros + 1, "no grant of its own network");
    assert_eq!(run.core(), AWAITING_RESEALED);
}

#[tokio::test]
async fn a_copy_that_was_sealed_again_goes_out_only_in_the_drain_of_its_network() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    run.pass(WAIT);
    run.mesh.answer_intros([refusal(), refusal()]);
    assert_eq!(counts(&run.resend().await), (0, 1, 0, 0));
    let mut second = run.second().await;
    run.pass(PAST_THE_WAIT);

    let report = run.resend_in_changes_nothing(&mut second).await;

    assert_eq!((report.waiting_for_inbox(), report.to_send()), (0, 1));
    assert!(second.inbox.poll().await.unwrap().is_none());
    assert_eq!(counts(&run.resend().await), (1, 0, 0, 0));
    assert_eq!(run.core(), AWAITING_RESEALED);
}

#[tokio::test]
async fn a_copy_that_was_sealed_again_waits_at_its_age_limit_for_the_mailboxes_and_is_counted() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    run.pass(WAIT);
    run.mesh.answer_intros([refusal(), refusal()]);
    assert_eq!(counts(&run.resend().await), (0, 1, 0, 0));
    let mut second = run.second().await;
    run.pass(AGE_LIMIT);

    let report = run.resend_in_changes_nothing(&mut second).await;

    assert_eq!((report.waiting_for_inbox(), report.to_send()), (1, 1));
    assert!(run.inbox.poll().await.unwrap().is_none());
    assert!(second.inbox.poll().await.unwrap().is_none());
    let requests = run.requests();
    let last = run.resend_in(&mut second).await;
    assert_eq!((last.failed(), last.waiting_for_inbox()), (1, 0));
    assert_eq!(run.core(), Some(failed(FailureReason::Expired)));
    assert_eq!(run.requests(), requests, "the end is local");
}

#[tokio::test]
async fn what_is_left_of_a_network_keeps_its_state_until_its_mailbox_is_read() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    keep_grant_of(&alice, &bob);
    let mut second = run.second().await;
    let queued = run.queue(b"queued", true).await;
    let second_step = Duration::from_secs(1);
    run.pass(AGE_LIMIT.checked_sub(second_step).unwrap());

    let before = run.resend_in_changes_nothing(&mut second).await;

    assert_eq!((before.to_send(), before.awaiting_ack()), (1, 1));
    run.pass(second_step);
    let requests = run.requests();
    let at_the_limit = run.resend_in(&mut second).await;
    assert_eq!(at_the_limit.failed(), 1, "the queued copy needs no mailbox");
    assert_eq!(
        run.state_of(&queued),
        Some(DeliveryState::Failed(FailedReason::Expired))
    );
    assert_eq!(at_the_limit.waiting_for_inbox(), 1);
    assert_eq!(
        (at_the_limit.to_send(), at_the_limit.awaiting_ack()),
        (0, 1)
    );
    assert_eq!(run.requests(), requests, "the first end is local");
    run.pass(AGE_LIMIT);
    let unread = run.resend_in(&mut second).await;
    assert_eq!(
        (
            unread.failed(),
            unread.waiting_for_inbox(),
            unread.awaiting_ack()
        ),
        (0, 1, 1)
    );
    assert_eq!(run.core(), AWAITING_FIRST);
    assert_eq!(run.requests(), requests, "no node is asked");
    // The receiver of the first network still reads its mailbox, and nobody drains it.
    assert!(run.inbox.poll().await.unwrap().is_none());
    assert!(second.inbox.poll().await.unwrap().is_none());
    let requests = run.requests();
    let last = run.resend_in(&mut second).await;
    assert_eq!((last.failed(), last.waiting_for_inbox()), (1, 0));
    assert!(last.nothing_left());
    assert_eq!(run.core(), Some(failed(FailureReason::Expired)));
    assert_eq!(run.requests(), requests, "the second end is local");
}

#[tokio::test]
async fn a_kept_text_that_is_never_drained_again_ends_at_its_age_limit() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    let second = SdkNetworkId::from_proto(network(b"second"));
    let mut inbox = run
        .messenger
        .publish_inbox(&second, &roles())
        .await
        .unwrap();
    run.down();
    let sent = run.send(b"kept").await.unwrap();
    let requests = run.requests();
    let last_second = Duration::from_secs(1);
    run.pass(MAX_AGE.checked_sub(last_second).unwrap());
    for (step, failed, left) in [(last_second, 0, 1), (Duration::ZERO, 1, 0)] {
        let report = run
            .messenger
            .resend_queued(&mut inbox, &run.account, &run.card, &second)
            .await
            .unwrap();

        assert_eq!((report.failed(), report.to_send()), (failed, left));
        run.pass(step);
    }
    assert_eq!(
        run.state(&sent.copies()[0].id),
        Some(DeliveryState::Failed(FailedReason::Expired))
    );
    assert_eq!(run.requests(), requests, "the end is local");
}
