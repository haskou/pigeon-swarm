// SPDX-License-Identifier: AGPL-3.0-only
//! The optional retention of the history on real profiles: a stored contact, the copies a real
//! send queues, keeps or hands to a node, and a clock the test moves. A conversation with a queued
//! or pending copy keeps every row, an awaiting copy keeps its row and the ones after it, setting
//! retention on or lower prunes at once, and the schedule runs the prune again after a day. The
//! chunk and the verdict are tested in `pigeon-store` and `pigeon-core`; what may happen between two
//! parts of a run is in `parts`.

use std::time::Duration;

use pigeon_core::history::retention::RetentionSetting;
use pigeon_core::outbox::state::Trigger;
use pigeon_store::history;

use super::{
    outbox_paths::PostMode,
    outbox_resend::refusal,
    pending_scene::{Kept, parties, start},
    *,
};
use crate::{DeliveryState, messenger::Delivery};

mod parts;

const DAY: Duration = Duration::from_hours(24);

fn setting(rows: u32) -> RetentionSetting {
    RetentionSetting::new(rows).unwrap()
}

/// `count` texts the user sent to `bob` before the scene sends its own, oldest first.
fn fill(alice: &Party, bob: &Party, count: usize) {
    for number in 0..count {
        assert_eq!(
            alice
                .profile
                .record_sent_text(&bob.account_id(), format!("old {number}").as_bytes()),
            None
        );
    }
}

fn rows(alice: &Party, bob: &Party) -> u64 {
    history::usage(&alice.profile.database, &bob.account_id())
        .unwrap()
        .conversation
        .rows()
}

fn newest(alice: &Party, bob: &Party) -> String {
    let page = alice
        .profile
        .history_page(&bob.account_id(), None, 1)
        .unwrap();
    String::from_utf8(page.messages()[0].text().to_vec()).unwrap()
}

#[tokio::test]
async fn retention_is_off_by_default_and_the_schedule_deletes_nothing() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let run = Kept::stored(&alice, &bob, node, clock).await;
    fill(&alice, &bob, 150);

    alice.profile.prune_history_when_due();
    run.pass(DAY * 3);
    alice.profile.prune_history_when_due();

    assert_eq!(alice.profile.history_retention(), Ok(None));
    assert_eq!(rows(&alice, &bob), 150);
}

#[tokio::test]
async fn turning_retention_on_prunes_at_once_and_keeps_the_newest_rows() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let _run = Kept::stored(&alice, &bob, node, clock).await;
    fill(&alice, &bob, 220);

    alice
        .profile
        .set_history_retention(Some(setting(100)))
        .unwrap();

    assert_eq!(rows(&alice, &bob), 100);
    assert_eq!(newest(&alice, &bob), "old 219");
    let page = alice
        .profile
        .history_page(&bob.account_id(), None, 100)
        .unwrap();
    assert_eq!(
        String::from_utf8(page.messages()[99].text().to_vec()).unwrap(),
        "old 120"
    );
    assert_eq!(page.next(), None);
}

#[tokio::test]
async fn lowering_the_count_prunes_at_once() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let _run = Kept::stored(&alice, &bob, node, clock).await;
    fill(&alice, &bob, 260);
    alice
        .profile
        .set_history_retention(Some(setting(200)))
        .unwrap();
    assert_eq!(rows(&alice, &bob), 200);

    alice
        .profile
        .set_history_retention(Some(setting(100)))
        .unwrap();

    assert_eq!(rows(&alice, &bob), 100);
}

#[tokio::test]
async fn the_schedule_runs_after_a_day_and_not_before() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let run = Kept::stored(&alice, &bob, node, clock).await;
    fill(&alice, &bob, 120);
    alice
        .profile
        .set_history_retention(Some(setting(100)))
        .unwrap();
    assert_eq!(rows(&alice, &bob), 100);
    fill(&alice, &bob, 60);

    alice.profile.prune_history_when_due();
    assert_eq!(
        rows(&alice, &bob),
        160,
        "the run of the setting was a moment ago"
    );
    run.pass(Duration::from_secs(DAY.as_secs() - 1));
    alice.profile.prune_history_when_due();
    assert_eq!(rows(&alice, &bob), 160);
    run.pass(Duration::from_secs(1));
    alice.profile.prune_history_when_due();

    assert_eq!(rows(&alice, &bob), 100);
}

#[tokio::test]
async fn a_queued_copy_keeps_every_row_and_the_next_run_after_it_is_taken_prunes() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    node.mesh.answer_intros([refusal()]);
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    fill(&alice, &bob, 150);
    let sent = run.send(b"queued text").await.unwrap();
    assert!(
        matches!(sent.devices(), [(_, Delivery::Queued)]),
        "{sent:?}"
    );

    alice
        .profile
        .set_history_retention(Some(setting(100)))
        .unwrap();

    assert_eq!(
        rows(&alice, &bob),
        151,
        "a queued copy holds the conversation"
    );
    alice
        .profile
        .end_queued_copy(
            &bob.remote(),
            &sent.copies()[0].id.to_core(),
            Trigger::NodeAccepted,
        )
        .unwrap();
    run.pass(DAY);
    alice.profile.prune_history_when_due();
    assert_eq!(rows(&alice, &bob), 100);
    assert_eq!(newest(&alice, &bob), "queued text");
}

#[tokio::test]
async fn a_pending_text_keeps_every_row_and_a_sealed_one_lets_the_prune_go_on() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    fill(&alice, &bob, 150);
    run.down();
    let id = run.send(b"kept text").await.unwrap().copies()[0].id;
    assert_eq!(run.pending_names().len(), 1);

    alice
        .profile
        .set_history_retention(Some(setting(100)))
        .unwrap();

    assert_eq!(
        rows(&alice, &bob),
        151,
        "a pending text holds the conversation"
    );
    run.up();
    run.pass(DAY);
    run.resend().await.unwrap();
    assert_eq!(run.state(&id), Some(DeliveryState::Sent));
    alice.profile.prune_history_when_due();
    assert_eq!(rows(&alice, &bob), 100);
    assert_eq!(newest(&alice, &bob), "kept text");
}

#[tokio::test]
async fn an_awaiting_copy_keeps_its_row_and_every_row_after_it() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    let id = run.send(b"awaiting text").await.unwrap().copies()[0].id;
    assert_eq!(run.state(&id), Some(DeliveryState::Sent));
    fill(&alice, &bob, 130);

    alice
        .profile
        .set_history_retention(Some(setting(100)))
        .unwrap();

    assert_eq!(
        rows(&alice, &bob),
        131,
        "the text a copy still waits for is the lowest row and the floor"
    );
    assert!(
        alice
            .profile
            .sent_message(&bob.account_id(), 0)
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn an_awaiting_copy_past_the_age_limit_of_its_text_holds_no_row_and_a_clock_with_no_time_prunes_nothing()
 {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock.clone()).await;
    let id = run.send(b"awaiting text").await.unwrap().copies()[0].id;
    fill(&alice, &bob, 130);
    alice
        .profile
        .set_history_retention(Some(setting(100)))
        .unwrap();
    assert_eq!(
        rows(&alice, &bob),
        131,
        "the copy may still be sealed again"
    );
    let before_1970 =
        clock.now().duration_since(std::time::UNIX_EPOCH).unwrap() + Duration::from_secs(1);
    clock.set_back(before_1970);
    alice.profile.set_history_retention(None).unwrap();

    alice
        .profile
        .set_history_retention(Some(setting(100)))
        .unwrap();

    assert_eq!(rows(&alice, &bob), 131, "no time: no copy is called old");
    clock.advance(before_1970);
    run.pass(DAY * 7);
    alice.profile.prune_history_when_due();
    assert_eq!(rows(&alice, &bob), 100);
    assert_eq!(
        run.state(&id),
        Some(DeliveryState::Sent),
        "the prune ends no copy"
    );
}

#[tokio::test]
async fn a_new_open_deletes_the_old_rows_although_its_node_refuses_every_read_of_the_mailbox() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let parts = (node.mesh.clone(), std::sync::Arc::clone(&node.directory));
    {
        let _run = Kept::stored(&alice, &bob, node, clock.clone()).await;
        alice
            .profile
            .set_history_retention(Some(setting(100)))
            .unwrap();
        fill(&alice, &bob, 150);
    }
    alice.restart();
    let node = super::history::OneNode {
        mesh: parts.0,
        directory: parts.1,
    };
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.post.set_mode(PostMode::Refuses);

    assert!(run.inbox.poll().await.unwrap().is_none());

    assert!(run.inbox.last_mailbox_error().is_some());
    assert_eq!(rows(&alice, &bob), 100);
}

#[tokio::test]
async fn the_setting_stays_when_a_conversation_is_deleted_and_when_a_contact_is_removed() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let _run = Kept::stored(&alice, &bob, node, clock).await;
    fill(&alice, &bob, 5);
    alice
        .profile
        .set_history_retention(Some(setting(100)))
        .unwrap();

    alice
        .profile
        .delete_history_crypto(&bob.account_id())
        .unwrap();
    assert_eq!(alice.profile.history_retention(), Ok(Some(setting(100))));

    fill(&alice, &bob, 5);
    alice.profile.delete_contact(&bob.account_id()).unwrap();
    assert_eq!(alice.profile.history_retention(), Ok(Some(setting(100))));
    assert_eq!(rows(&alice, &bob), 0);
}
