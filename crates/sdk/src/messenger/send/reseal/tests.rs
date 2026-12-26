// SPDX-License-Identifier: AGPL-3.0-only
//! The two loops over the copies awaiting their acknowledgement, at three copies whose text is
//! gone from the history: each ends one copy for each row and asks no node.

use pigeon_core::outbox::inbox_read::OwnMailboxes;

use pigeon_store::outbox::SealedBlob;

use super::{DueReseal, ResealEnd};
use crate::{
    closing::{
        Closing,
        tests::{already_requested, counted_after_each_poll},
    },
    error::SdkError,
    messenger::send::{
        report::ResendReport,
        tests::kept_rows::{PassNode, ROWS, Rows},
    },
};

/// Three copies that a node took, and the time of a new seal is over.
fn awaiting() -> (Rows, Vec<DueReseal>) {
    let rows = Rows::new();
    let ids = rows.send_copies();
    rows.pass_the_age_limit();
    let state = SealedBlob::for_tests(&[]).state;
    let due = ids
        .into_iter()
        .map(|id| DueReseal {
            address: rows.address(),
            id,
            history_index: 100,
            written_at: 0,
            state,
            early: false,
        })
        .collect();
    (rows, due)
}

#[test]
fn the_rules_of_the_awaiting_copies_give_the_thread_back_between_two_copies() {
    let (rows, _) = awaiting();
    let mut report = ResendReport::default();

    let counts = counted_after_each_poll(
        rows.messenger().settle_awaiting(
            rows.account(),
            &[rows.device],
            &OwnMailboxes::unread(b"public"),
            &mut report,
        ),
        || rows.ended(),
    );

    assert_eq!(counts, [1, 2, 3]);
}

#[tokio::test]
async fn the_rules_of_the_awaiting_copies_touch_none_once_a_close_was_requested() {
    let (rows, _) = awaiting();
    let devices = [rows.device];
    let unread = OwnMailboxes::unread(b"public");
    let mut report = ResendReport::default();
    let messenger = rows.messenger().ending_at(already_requested());
    messenger
        .settle_awaiting(rows.account(), &devices, &unread, &mut report)
        .await
        .unwrap();
    drop(messenger);
    assert_eq!(rows.ended(), 0);

    let rows = rows.reopened();
    for ended in [ROWS, 0] {
        let before = rows.ended();
        rows.messenger()
            .settle_awaiting(rows.account(), &devices, &unread, &mut report)
            .await
            .unwrap();
        assert_eq!(rows.ended() - before, ended, "each once after the reopen");
    }
}

#[tokio::test]
async fn the_new_seals_give_the_thread_back_between_two_copies() {
    let (rows, due) = awaiting();
    let messenger = rows.messenger();
    let (mut inbox, mut node) = (rows.inbox().await, PassNode::new());
    let mut report = ResendReport::default();

    let counts = counted_after_each_poll(
        messenger.reseal_due(
            &mut inbox,
            &mut node.pass(),
            &rows.device,
            &due,
            &mut report,
        ),
        || rows.ended(),
    );

    assert_eq!(counts, [1, 2, 3]);
    assert_eq!(report.dropped(), ROWS);
}

#[tokio::test]
async fn no_copy_is_sealed_again_once_a_close_was_requested_and_the_flush_is_left_out() {
    let (rows, due) = awaiting();

    let (end, _) = reseal_by(&rows, &due, already_requested()).await;

    assert_eq!(end, Ok(ResealEnd::Closed));
    assert_eq!(rows.ended(), 0);

    let rows = rows.reopened();
    for ended in [ROWS, 0] {
        let (end, report) = reseal_by(&rows, &due, Closing::never()).await;
        assert_eq!(end, Ok(ResealEnd::Done));
        assert_eq!(report.dropped(), ended, "each once after the reopen");
    }
}

/// One pass of the new seals over `due` by a messenger that ends at `closing`.
async fn reseal_by(
    rows: &Rows,
    due: &[DueReseal],
    closing: Closing,
) -> (Result<ResealEnd, SdkError>, ResendReport) {
    let messenger = rows.messenger().ending_at(closing);
    let (mut inbox, mut node) = (rows.inbox().await, PassNode::new());
    let mut report = ResendReport::default();
    let end = messenger
        .reseal_due(&mut inbox, &mut node.pass(), &rows.device, due, &mut report)
        .await;
    (end, report)
}
