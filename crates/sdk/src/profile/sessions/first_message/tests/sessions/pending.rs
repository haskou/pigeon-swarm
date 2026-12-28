// SPDX-License-Identifier: AGPL-3.0-only
//! A text that cannot be sealed yet is kept (ADR 0021 section 2.6.2, "Pending"): the keep, what is
//! never kept, the local rules that end a kept text before any node is asked, and the seal once the
//! keys arrive. Real profiles and a stored contact; the node is the mesh double.

use pigeon_core::outbox::state::{DeliveryState as CoreState, DropReason};
use pigeon_store::history::Direction;

use super::{
    identity_change::{conflicting_doc, marks_a_change_of, verifies},
    outbox_resend::{card_at, texts_of},
    pending_scene::{Kept, MAX_AGE, parties, reconfirms, start},
    revoked_support::{learn, revoking_list},
    send_conflict::OtherHandle,
    *,
};
use crate::{
    DeliveryState, FailedReason, messenger::Delivery, profile::sessions::device_send::test_hook,
};

#[tokio::test]
async fn a_text_sent_while_no_node_answers_is_kept_and_sealed_once_a_node_does() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.down();

    let sent = run.send(b"to bob").await.unwrap();

    assert!(
        matches!(sent.devices(), [(_, Delivery::Queued)]),
        "{sent:?}"
    );
    assert!(!sent.taken_for_every_device());
    let id = sent.copies()[0].id;
    assert_eq!(run.state(&id), Some(DeliveryState::Pending));
    assert_eq!(run.pending_names().len(), 1);
    assert_eq!(
        texts_of(&alice, &bob),
        [("to bob".to_owned(), Direction::Sent)],
        "one history row, written with the kept text"
    );
    assert_eq!(alice.row_for(&bob), None, "no session step was made");
    assert_eq!(run.mesh.intro_attempts(), 0);

    run.up();
    let report = run.resend().await.unwrap();

    assert_eq!(report.sent(), 1);
    assert_eq!(run.state(&id), Some(DeliveryState::Sent), "the id is kept");
    assert_eq!(run.pending_names().len(), 0);
    assert_eq!(run.mesh.stored_intros().len(), 1);
    assert_eq!(
        texts_of(&alice, &bob).len(),
        1,
        "the row is not written again"
    );
    assert!(alice.row_for(&bob).is_some());
}

#[tokio::test]
async fn a_second_resend_does_not_seal_a_text_again() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.down();
    run.send(b"to bob").await.unwrap();
    run.up();
    run.resend().await.unwrap();
    let intros = run.mesh.intro_attempts();

    let again = run.resend().await.unwrap();

    assert_eq!((again.sent(), again.still_queued()), (0, 0));
    assert_eq!(run.mesh.intro_attempts(), intros);
}

#[tokio::test]
async fn a_failed_move_leaves_the_text_kept_and_the_address_waiting() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.down();
    let id = run.send(b"to bob").await.unwrap().copies()[0].id;

    let failed = run.resend().await;

    assert!(
        matches!(failed, Err(SdkError::Transport(_))),
        "the list fetch failed: {failed:?}"
    );
    assert_eq!(run.state(&id), Some(DeliveryState::Pending));
    run.up();
    let waiting = run.resend().await.unwrap();
    assert_eq!(
        (waiting.sent(), waiting.still_queued()),
        (0, 0),
        "the address waits after a failure"
    );
    run.pass(std::time::Duration::from_hours(1));
    let moved = run.resend().await.unwrap();
    assert_eq!(moved.sent(), 1);
    assert_eq!(run.state(&id), Some(DeliveryState::Sent));
}

#[tokio::test]
async fn a_text_for_a_card_with_no_stored_contact_is_not_kept_and_writes_nothing() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stranger(&alice, &bob, node, clock).await;
    run.down();

    let refused = run.send(b"to bob").await;

    assert!(
        matches!(refused, Err(SdkError::Transport(_))),
        "{refused:?}"
    );
    assert_eq!(run.pending_names().len(), 0);
    assert_eq!(texts_of(&alice, &bob).len(), 0, "no history row");
}

#[tokio::test]
async fn a_grant_only_answer_while_no_node_answers_is_not_kept() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.down();

    let refused = run
        .messenger
        .accept(&mut run.inbox, &run.card, &run.network)
        .await;

    assert!(
        matches!(refused, Err(SdkError::Transport(_))),
        "{refused:?}"
    );
    assert_eq!(run.pending_names().len(), 0);
}

#[tokio::test]
async fn a_text_for_a_verified_contact_marked_changed_is_not_kept() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    verifies(&alice, &bob);
    marks_a_change_of(&alice.profile, &bob);
    run.down();

    let refused = run.send(b"to bob").await;

    assert!(refused.is_err(), "{refused:?}");
    assert_eq!(run.pending_names().len(), 0);
    assert_eq!(texts_of(&alice, &bob).len(), 0);
}

#[tokio::test]
async fn a_text_for_an_unverified_contact_marked_changed_is_not_kept() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    marks_a_change_of(&alice.profile, &bob);
    run.down();

    let refused = run.send(b"to bob").await;

    assert!(
        matches!(refused, Err(SdkError::Transport(_))),
        "{refused:?}"
    );
    assert_eq!(
        run.pending_names().len(),
        0,
        "a warning the user never saw is not kept"
    );
}

#[tokio::test]
async fn a_mark_set_after_the_keep_holds_the_text_and_clearing_it_lets_it_go() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    verifies(&alice, &bob);
    run.down();
    let id = run.send(b"to bob").await.unwrap().copies()[0].id;
    marks_a_change_of(&alice.profile, &bob);
    run.up();
    let requests = run.requests();

    let held = run.resend().await.unwrap();

    assert_eq!((held.sent(), held.still_queued()), (0, 1));
    assert_eq!(run.state(&id), Some(DeliveryState::Pending));
    assert_eq!(
        run.requests(),
        requests,
        "no node was asked while the gate is closed"
    );
    reconfirms(&alice, &bob);

    let released = run.resend().await.unwrap();

    assert_eq!(released.sent(), 1);
    assert_eq!(run.state(&id), Some(DeliveryState::Sent));
}

#[tokio::test]
async fn a_text_held_by_a_closed_gate_still_fails_at_the_age_limit() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    verifies(&alice, &bob);
    run.down();
    let id = run.send(b"to bob").await.unwrap().copies()[0].id;
    marks_a_change_of(&alice.profile, &bob);
    run.up();
    run.pass(MAX_AGE);

    let expired = run.resend().await.unwrap();

    assert_eq!(expired.failed(), 1);
    assert_eq!(
        run.state(&id),
        Some(DeliveryState::Failed(FailedReason::Expired))
    );
    assert_eq!(run.pending_names().len(), 0);
}

#[tokio::test]
async fn a_text_past_its_age_limit_ends_as_expired_with_no_node_asked() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.down();
    let id = run.send(b"to bob").await.unwrap().copies()[0].id;
    run.pass(MAX_AGE);
    let requests = run.requests();

    let report = run.resend().await.unwrap();

    assert_eq!((report.failed(), report.sent()), (1, 0));
    assert_eq!(
        run.state(&id),
        Some(DeliveryState::Failed(FailedReason::Expired))
    );
    assert_eq!(run.requests(), requests, "the age limit needs no node");
}

#[tokio::test]
async fn a_text_one_second_inside_its_age_limit_is_still_kept() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.down();
    let id = run.send(b"to bob").await.unwrap().copies()[0].id;
    run.pass(MAX_AGE.saturating_sub(std::time::Duration::from_secs(1)));

    let failed = run.resend().await;

    assert!(matches!(failed, Err(SdkError::Transport(_))), "{failed:?}");
    assert_eq!(run.state(&id), Some(DeliveryState::Pending));
}

#[tokio::test]
async fn a_contact_deleted_after_the_keep_drops_the_text_and_keeps_no_row() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.down();
    let id = run.send(b"to bob").await.unwrap().copies()[0].id;

    alice.profile.delete_contact(&bob.account_id()).unwrap();

    assert_eq!(
        run.core(&id),
        Some(CoreState::Dropped(DropReason::ContactGone))
    );
    assert_eq!(run.pending_names().len(), 0);
}

#[tokio::test]
async fn a_device_revoked_after_the_keep_loses_its_kept_text_with_its_key() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.down();
    let id = run.send(b"to bob").await.unwrap().copies()[0].id;

    learn(&alice, &bob, &revoking_list(&bob, FIRST_VERSION + 1)).unwrap();

    assert_eq!(
        run.core(&id),
        Some(CoreState::Dropped(DropReason::Revoked)),
        "dropped in the transaction that stores the list"
    );
    assert_eq!(run.pending_names().len(), 0);
}

#[tokio::test]
async fn deleting_the_conversation_drops_a_kept_text_and_nothing_seals_another_text() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.down();
    let id = run.send(b"first").await.unwrap().copies()[0].id;

    alice
        .profile
        .delete_history_crypto(&bob.account_id())
        .unwrap();
    run.up();
    // The index of the history restarts: a later text takes row 0 again.
    let second = run.send(b"second").await.unwrap();
    let report = run.resend().await.unwrap();

    assert_eq!(
        run.core(&id),
        Some(CoreState::Dropped(DropReason::HistoryGone))
    );
    assert_eq!(second.copies().len(), 1);
    assert_eq!(
        report.sent(),
        0,
        "the dropped text is not sent as another one"
    );
    assert_eq!(
        texts_of(&alice, &bob),
        [("second".to_owned(), Direction::Sent)]
    );
}

#[tokio::test]
async fn a_mark_set_after_the_keep_holds_the_text_of_an_unverified_contact_too() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.down();
    let id = run.send(b"to bob").await.unwrap().copies()[0].id;
    marks_a_change_of(&alice.profile, &bob);
    run.up();
    let requests = run.requests();

    let held = run.resend().await.unwrap();

    assert_eq!((held.sent(), held.still_queued()), (0, 1), "{held:?}");
    assert_eq!(run.state(&id), Some(DeliveryState::Pending));
    assert_eq!(
        run.requests(),
        requests,
        "no node was asked while the gate is closed"
    );
}

#[tokio::test]
async fn a_mark_stored_while_a_kept_text_is_sealed_stops_the_seal_and_clearing_it_lets_it_go() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.down();
    let id = run.send(b"to bob").await.unwrap().copies()[0].id;
    run.up();
    let other = OtherHandle::of(&alice, &bob);
    let (doc, list, peer) = (
        conflicting_doc(&bob),
        bob.device_list.clone(),
        bob.account_id(),
    );
    // Another handle marks Bob between the seal and the commit of the move: the gate the drain
    // read has passed, the one in the commit transaction must hold.
    let hook = test_hook::set(move || {
        let _ = other.profile.accept_contact_crypto(&peer, &doc, &list);
    });

    let held = run.resend().await.unwrap();
    drop(hook);

    assert_eq!((held.sent(), held.still_queued()), (0, 1), "{held:?}");
    assert_eq!(run.state(&id), Some(DeliveryState::Pending));
    assert_eq!(alice.row_for(&bob), None, "the session step was not stored");
    assert!(
        alice
            .profile
            .queue_head(
                &SessionRecordAddress::of(&bob.remote()).unwrap(),
                &OwnMailboxes::unread(b"public")
            )
            .unwrap()
            .is_none(),
        "no queued copy"
    );
    reconfirms(&alice, &bob);
    run.pass(std::time::Duration::from_hours(1));

    let released = run.resend().await.unwrap();

    assert_eq!(released.sent(), 1, "{released:?}");
    assert_eq!(run.state(&id), Some(DeliveryState::Sent));
}

#[tokio::test]
async fn a_text_for_the_own_account_is_never_kept() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.down();
    let own_card = card_at(&alice, 1);

    let refused = run
        .messenger
        .send(&mut run.inbox, &own_card, &run.network, b"to myself")
        .await;

    assert!(refused.is_err(), "{refused:?}");
    assert_eq!(run.pending_names().len(), 0, "no pending row");
    assert_eq!(texts_of(&alice, &alice).len(), 0, "no history row");
}

#[tokio::test]
async fn a_live_send_to_an_unverified_contact_marked_changed_still_goes_with_its_warning() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    marks_a_change_of(&alice.profile, &bob);

    let sent = run.send(b"to bob").await.unwrap();

    assert!(
        matches!(sent.devices(), [(_, Delivery::Intro)]),
        "the gate that holds a kept text back does not hold a live send: {sent:?}"
    );
    assert!(sent.identity_changed(), "the warning goes with it");
    assert_eq!(run.pending_names().len(), 0);
}
