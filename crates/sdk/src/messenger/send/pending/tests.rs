// SPDX-License-Identifier: AGPL-3.0-only
//! Which failures of a send may keep its text: the closed list of the wire's failures, no other.
//! The two loops over the kept texts: what they do for each text, and what they leave kept when
//! the handle closes or a text cannot move.

use std::collections::HashSet;

use pigeon_core::outbox::{MessageId, pending::HistoryRow};
use pigeon_crypto::error::{DirectoryError, RecordError};
use pigeon_store::outbox::PendingCopy;
use tokio::sync::watch;

use super::{DuePending, history_row_of, keepable, written_among};
use crate::{
    closing::{
        Closing,
        tests::{already_requested, counted_after_each_poll},
    },
    error::{PeerBundleCause, RecordCause, SdkError, TransportError},
    messenger::{
        OutboxCap,
        send::{
            Content, Delivery, Target,
            report::ResendReport,
            reseal::ResealPass,
            tests::kept_rows::{PassNode, ROWS, Rows},
        },
    },
    profile::{HistoryWriteError, SentRow},
    test_network::network,
};

#[test]
fn only_a_failure_of_the_wire_or_an_unconfirmed_record_may_keep_a_text() {
    let kept = [
        SdkError::Transport(TransportError::TimedOut),
        SdkError::SessionNotConfirmed,
    ];

    for error in &kept {
        assert!(keepable(error), "{error:?}");
    }
}

#[test]
fn a_failure_that_says_the_text_can_never_go_keeps_nothing() {
    let never = [
        SdkError::PeerRecord(RecordCause(RecordError::WrongAccount)),
        SdkError::PeerBundle(PeerBundleCause(DirectoryError::DeviceNotActive)),
        SdkError::VerifiedIdentityChanged,
        SdkError::OutboxFull(OutboxCap::Device),
        SdkError::HistoryWrite(HistoryWriteError::ConversationFull),
        SdkError::HistoryWrite(HistoryWriteError::ProfileFull),
        SdkError::OwnDeviceRemoved,
        SdkError::ClockUnusable,
        SdkError::ReceiverOfAnotherProfile,
        SdkError::ReceiverOfAnotherNetwork,
        SdkError::OwnListAsContactList,
        SdkError::OwnRecordsNotPublished,
        SdkError::NoNodeAddress,
        SdkError::CopyExpired,
    ];

    for error in &never {
        assert!(!keepable(error), "{error:?}");
    }
}

fn kept_at(history_index: u64) -> PendingCopy {
    PendingCopy::new(
        MessageId::from_bytes([7; 16]),
        1_800_000_000,
        history_index,
        vec![1],
    )
    .unwrap()
}

#[test]
fn a_kept_text_whose_index_is_in_the_written_set_is_written_at_its_enqueue_time() {
    let written = HashSet::from([4, 9]);

    assert_eq!(
        history_row_of(&written, &kept_at(9)),
        HistoryRow::Written {
            written_at: 1_800_000_000
        }
    );
}

#[test]
fn a_kept_text_whose_index_is_missing_from_the_written_set_is_gone() {
    let written = HashSet::from([4, 9]);

    assert_eq!(history_row_of(&written, &kept_at(5)), HistoryRow::Gone);
    assert_eq!(
        history_row_of(&HashSet::new(), &kept_at(4)),
        HistoryRow::Gone
    );
}

#[test]
fn each_index_of_the_kept_texts_is_asked_once_and_only_the_written_ones_are_kept() {
    let mut asked = Vec::new();

    let written = written_among([4, 9, 4, 5, 9, 4].into_iter(), |index| {
        asked.push(index);
        Ok(index != 5)
    })
    .unwrap();

    assert_eq!(asked, [4, 9, 5], "one read for each distinct index");
    assert_eq!(written, HashSet::from([4, 9]));
}

#[test]
fn a_failed_read_of_a_kept_text_is_the_error_of_the_pass() {
    let written = written_among([4].into_iter(), |_| Err(SdkError::ClockUnusable));

    assert!(matches!(written, Err(SdkError::ClockUnusable)));
}

/// Three texts kept for one device, past their age limit.
fn aged() -> Rows {
    let rows = Rows::new();
    rows.keep_texts();
    rows.pass_the_age_limit();
    rows
}

#[test]
fn the_rules_of_the_kept_texts_give_the_thread_back_between_two_texts() {
    let rows = aged();
    let mut report = ResendReport::default();

    let counts = counted_after_each_poll(
        rows.messenger().settle_pending(
            rows.account(),
            &[rows.device],
            &network(b"public"),
            &mut report,
        ),
        || ROWS - rows.kept(),
    );

    assert_eq!(counts, [1, 2, 3]);
}

#[tokio::test]
async fn the_rules_of_the_kept_texts_touch_none_once_a_close_was_requested() {
    let rows = aged();
    let mut report = ResendReport::default();
    let due = rows
        .messenger()
        .ending_at(already_requested())
        .settle_pending(
            rows.account(),
            &[rows.device],
            &network(b"public"),
            &mut report,
        )
        .await
        .unwrap();
    assert!(due.is_empty());
    assert_eq!((report.failed, rows.kept()), (0, ROWS));

    let rows = rows.reopened();
    for ended in [ROWS, 0] {
        let mut report = ResendReport::default();
        rows.messenger()
            .settle_pending(
                rows.account(),
                &[rows.device],
                &network(b"public"),
                &mut report,
            )
            .await
            .unwrap();
        assert_eq!(report.failed, ended, "each once after the reopen");
    }
    assert_eq!(rows.kept(), 0);
}

/// How far past the last index of the history the one of a text that is gone lies.
const GONE: u64 = 100;

/// The kept texts of `rows` as the pass takes them, with the text of each gone from the history.
fn with_no_text(rows: &Rows) -> Vec<DuePending> {
    let address = rows.address();
    rows.profile
        .pending_copies(&address)
        .unwrap()
        .iter()
        .map(|copy| DuePending {
            address: address.clone(),
            id: *copy.id(),
            history_index: copy.history_index() + GONE,
            enqueued_at: copy.enqueued_at(),
        })
        .collect()
}

#[tokio::test]
async fn the_move_of_the_kept_texts_gives_the_thread_back_between_two_texts() {
    let rows = Rows::new();
    rows.keep_texts();
    let messenger = rows.messenger();
    let (mut inbox, mut node) = (rows.inbox().await, PassNode::new());
    let mut report = ResendReport::default();

    let counts = counted_after_each_poll(
        messenger.move_pending(
            &mut inbox,
            &mut node.pass(),
            &rows.device,
            &with_no_text(&rows),
            &mut report,
        ),
        || ROWS - rows.kept(),
    );

    assert_eq!(counts, [1, 2, 3]);
}

/// One pass of the move over `due`, kept texts of `rows`, by a messenger that ends at `closing`.
async fn move_by(
    rows: &Rows,
    due: &[DuePending],
    closing: Closing,
) -> (Result<bool, SdkError>, ResendReport) {
    let messenger = rows.messenger().ending_at(closing);
    let (mut inbox, mut node) = (rows.inbox().await, PassNode::new());
    let mut report = ResendReport::default();
    let stays = messenger
        .move_pending(&mut inbox, &mut node.pass(), &rows.device, due, &mut report)
        .await;
    (stays, report)
}

#[tokio::test]
async fn the_move_of_the_kept_texts_leaves_them_all_once_a_close_was_requested() {
    let rows = Rows::new();
    rows.keep_texts();
    let in_order = rows.kept_ids();

    let (stays, report) = move_by(&rows, &with_no_text(&rows), already_requested()).await;

    assert_eq!(stays, Ok(true));
    assert_eq!(report.still_queued(), ROWS);
    assert_eq!(rows.kept_ids(), in_order);

    let rows = rows.reopened();
    for ended in [ROWS, 0] {
        let (stays, report) = move_by(&rows, &with_no_text(&rows), Closing::never()).await;
        assert_eq!(stays, Ok(false));
        assert_eq!(report.dropped(), ended, "each once after the reopen");
    }
    assert_eq!(rows.kept(), 0);
}

#[tokio::test]
async fn a_close_after_the_first_text_moved_leaves_the_ones_behind_it_and_counts_only_them() {
    let rows = Rows::new();
    rows.keep_texts();
    let behind = rows.kept_ids()[1..].to_vec();
    let due = with_no_text(&rows);
    let (signal, requested) = watch::channel(false);

    // The pass is polled first: the signal comes when it gives the thread back.
    let ((stays, report), ()) = tokio::join!(move_by(&rows, &due, Closing::of(requested)), async {
        signal.send(true).unwrap();
    });

    assert_eq!(stays, Ok(true));
    assert_eq!((report.dropped(), report.still_queued()), (1, ROWS - 1));
    assert_eq!(rows.kept_ids(), behind);
}

/// The directory of the pass serves no record, so a text that is there cannot be sealed.
#[tokio::test]
async fn a_text_that_cannot_move_leaves_the_ones_behind_it_and_counts_itself_and_them() {
    let rows = Rows::new();
    rows.keep_texts();
    let behind = rows.kept_ids()[1..].to_vec();
    let mut due = with_no_text(&rows);
    for copy in &mut due[1..] {
        copy.history_index -= GONE;
    }

    let (stays, report) = move_by(&rows, &due, Closing::never()).await;

    assert_eq!(stays, Ok(true));
    assert_eq!((report.dropped(), report.still_queued()), (1, ROWS - 1));
    assert_eq!(rows.kept_ids(), behind);
}

/// The pass answers that some texts stay, and never an error, which would lose the new one.
#[tokio::test]
async fn a_send_behind_the_kept_texts_keeps_its_own_behind_them_once_a_close_was_requested() {
    let rows = Rows::new();
    rows.keep_texts();
    let before = rows.kept_ids();
    let messenger = rows.messenger().ending_at(already_requested());
    let (mut inbox, mut node) = (rows.inbox().await, PassNode::new());
    let ResealPass {
        directory,
        nodes,
        network,
        ..
    } = node.pass();
    let sent_ms = rows.profile.outbox_now().unwrap() * 1_000;
    let target = Target {
        peer: rows.account(),
        device_id: rows.device.device_id(),
        network,
        content: Content::Text {
            text: b"behind them",
            row: SentRow::at(sent_ms),
        },
    };

    let routed = messenger
        .route_in_order(&mut inbox, directory, nodes, &target)
        .await;

    assert_eq!(routed.delivery, Delivery::Queued);
    let after = rows.kept_ids();
    assert_eq!(after[..ROWS], before);
    assert_eq!(after.len(), ROWS + 1);
}
