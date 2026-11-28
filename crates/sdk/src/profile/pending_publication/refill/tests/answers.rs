// SPDX-License-Identifier: AGPL-3.0-only
//! What the answer of a node to a refill batch means (ADR 0014 section 2.6.1;
//! spec 4.9.6 rule (b)): an answer that can be true confirms the batch and
//! stamps the keys it shows gone, a refusal drops the batch, `STALE` signs one
//! more above its floor, and anything else keeps the keys and the signed bytes
//! to be sent again first. Then the 30 days: the wipe of the stamped keys and
//! of the keys of a node that stays silent.

use pigeon_net::directory::ErrorCode;
use pigeon_proto::directory::PrekeyBatch;
use pigeon_store::error::StoreError;

use std::{cell::Cell, rc::Rc};

use super::{
    Answer, Device, PEER, PUBLIC, PoolNode, RefillError, Refilled, START, ids_of, refill,
    set_between_read_and_replace, sorted,
};
use crate::{
    directory::PrekeyReceipt,
    error::{SdkError, TransportError},
    profile::{
        NodeFaultCause,
        pending_publication::retired::{KEEP_SECONDS, RetiredList, StoredRetired},
    },
};

fn receipt(stored: u32, rejected: u32) -> PrekeyReceipt {
    PrekeyReceipt { stored, rejected }
}

/// The next refill sends the kept bytes first, then a batch of no keys (the
/// device holds the most), and the node's answer confirms both.
async fn assert_the_kept_batch_is_sent_again_first(device: &Device, sent: &PrekeyBatch) {
    let (outcome, node) = refill(&device.profile, PoolNode::holding(60)).await;

    assert_eq!(
        outcome.unwrap(),
        Refilled {
            keys: 0,
            receipt: receipt(100, 0)
        }
    );
    assert_eq!(node.batches.len(), 2);
    assert_eq!(&node.batches[0], sent, "the same bytes, first");
    assert_eq!(node.batches[1].sequence, sent.sequence + 1);
    assert!(
        device.kept_unconfirmed().is_none(),
        "the answer confirmed it"
    );
    assert_eq!(sorted(device.ledger().all_ids()), device.held());
}

// ---- an answer that can be true --------------------------------------------------

#[tokio::test]
async fn keys_the_node_counts_in_rejected_leave_the_held_set() {
    let device = Device::published(20);
    let before = device.held();
    let mut node = PoolNode::holding(20);
    node.max_pool = 30;

    let (outcome, node) = refill(&device.profile, node).await;

    assert_eq!(
        outcome.unwrap(),
        Refilled {
            keys: 80,
            receipt: receipt(30, 70)
        }
    );
    let published = ids_of(&node.batches[0]);
    assert_eq!(
        device.held(),
        sorted([before, published[..10].to_vec()].concat()),
        "the 10 keys the node stored stay, the 70 it did not leave"
    );
    assert_eq!(sorted(device.ledger().all_ids()), device.held());
    assert!(device.retired().is_empty(), "30 stored of 30 confirmed");
}

#[tokio::test]
async fn a_report_that_cannot_be_true_changes_nothing_and_the_batch_is_sent_again() {
    let reports = [
        ("more rejected than sent", receipt(100, 41)),
        ("fewer stored than kept", receipt(39, 0)),
        ("more stored than the cap", receipt(101, 0)),
    ];
    for (name, report) in reports {
        let device = Device::published(60);
        let answer = Answer::Report {
            stored: report.stored,
            rejected: report.rejected,
        };

        let (outcome, node) = refill(&device.profile, PoolNode::answering(60, answer)).await;

        assert!(
            matches!(outcome, Err(RefillError::ReceiptInvalid)),
            "{name}: {outcome:?}"
        );
        assert_eq!(device.held().len(), 100, "{name}: no key left");
        assert!(device.retired().is_empty(), "{name}: nothing stamped");
        let sent = node.batches[0].clone();
        assert_eq!(device.kept_unconfirmed().as_ref(), Some(&sent), "{name}");
        assert_the_kept_batch_is_sent_again_first(&device, &sent).await;
    }
}

// ---- a refusal ----------------------------------------------------------------

#[tokio::test]
async fn a_batch_the_node_refuses_leaves_the_held_set_as_it_was_and_is_not_kept() {
    let device = Device::published(60);
    let before = device.held();

    let (outcome, node) = refill(
        &device.profile,
        PoolNode::answering(60, Answer::Refuse(ErrorCode::QuotaExceeded)),
    )
    .await;

    assert!(
        matches!(
            outcome,
            Err(RefillError::Sdk(SdkError::Transport(
                TransportError::DirectoryRefused {
                    code: ErrorCode::QuotaExceeded,
                    ..
                }
            )))
        ),
        "{outcome:?}"
    );
    assert_eq!(node.batches.len(), 1, "a refusal is not sent again");
    assert_eq!(device.held(), before, "a refused batch is held by no node");
    assert!(device.kept_unconfirmed().is_none());
    assert_eq!(sorted(device.ledger().all_ids()), before);
    assert_eq!(device.highest_sent(PEER), Some(2), "the number is spent");

    let (_, next) = refill(&device.profile, PoolNode::holding(60)).await;
    assert_eq!(next.batches[0].sequence, 3);
}

// ---- an answer that proves nothing -----------------------------------------------

#[tokio::test]
async fn a_timeout_an_internal_error_and_a_wrong_answer_keep_the_keys_and_the_bytes() {
    let unproven = [
        ("a timeout", Answer::TimedOut),
        ("INTERNAL", Answer::Refuse(ErrorCode::Internal)),
        ("an answer of another kind", Answer::Unexpected),
    ];
    for (name, answer) in unproven {
        let device = Device::published(60);

        let (outcome, node) = refill(&device.profile, PoolNode::answering(60, answer)).await;

        assert!(
            matches!(outcome, Err(RefillError::Sdk(SdkError::Transport(_)))),
            "{name}: {outcome:?}"
        );
        assert_eq!(device.held().len(), 100, "{name}: the node may have them");
        assert_eq!(device.retired().len(), 0);
        let sent = node.batches[0].clone();
        assert_eq!(device.kept_unconfirmed().as_ref(), Some(&sent), "{name}");
        assert_the_kept_batch_is_sent_again_first(&device, &sent).await;
    }
}

#[tokio::test]
async fn a_batch_sent_again_is_answered_with_a_refusal_and_its_keys_leave() {
    let device = Device::published(60);
    let before = device.held();
    let (_, node) = refill(&device.profile, PoolNode::answering(60, Answer::TimedOut)).await;
    let lost = ids_of(&node.batches[0]);

    let node = PoolNode::scripted(
        60,
        &[Answer::Refuse(ErrorCode::QuotaExceeded), Answer::Store],
    );
    let (outcome, node) = refill(&device.profile, node).await;

    assert!(outcome.is_ok(), "{outcome:?}");
    assert_eq!(node.batches.len(), 2, "the kept bytes, then a new batch");
    assert_eq!(node.batches[0].sequence, 2);
    assert_eq!(node.batches[1].sequence, 3);
    assert!(lost.iter().all(|id| !device.held().contains(id)));
    let again = ids_of(&node.batches[1]);
    assert_eq!(device.held(), sorted([before, again].concat()));
}

// ---- STALE -------------------------------------------------------------------------

#[tokio::test]
async fn stale_drops_the_batch_and_signs_one_more_above_the_floor_it_reports() {
    // The first batch is signed at 2, so the window ends at 2 + 1 024.
    let floors = [(7, 8), (1, 3), (2, 3), (1026, 1027)];
    for (current, expected) in floors {
        let device = Device::published(60);
        let before = device.held();

        let node = PoolNode::scripted(60, &[Answer::Stale(current)]);
        let (outcome, node) = refill(&device.profile, node).await;

        assert_eq!(
            outcome.unwrap(),
            Refilled {
                keys: 40,
                receipt: receipt(100, 0)
            },
            "floor {current}"
        );
        assert_eq!(node.batches.len(), 2);
        assert_eq!(node.batches[0].sequence, 2);
        assert_eq!(node.batches[1].sequence, expected, "floor {current}");
        let stale = ids_of(&node.batches[0]);
        let signed_again = ids_of(&node.batches[1]);
        assert!(
            stale.iter().all(|id| !signed_again.contains(id)),
            "the keys of the stale batch are not reused"
        );
        assert_eq!(
            device.held(),
            sorted([before, signed_again].concat()),
            "the stale batch's keys left"
        );
        assert_eq!(device.highest_sent(PEER), Some(expected));
        assert_eq!(device.signed_floor().batch_sequence, expected);
        assert!(device.kept_unconfirmed().is_none());
    }
}

#[tokio::test]
async fn a_floor_beyond_the_window_is_a_node_fault_and_the_batch_is_dropped() {
    let device = Device::published(60);
    let before = device.held();

    let node = PoolNode::scripted(60, &[Answer::Stale(2 + 1024 + 1)]);
    let (outcome, node) = refill(&device.profile, node).await;

    assert!(
        matches!(
            outcome,
            Err(RefillError::NodeFault(NodeFaultCause::BeyondWindow))
        ),
        "{outcome:?}"
    );
    assert_eq!(node.batches.len(), 1, "no second batch is signed");
    assert_eq!(device.held(), before);
    assert!(device.kept_unconfirmed().is_none());
}

#[tokio::test]
async fn a_stale_answer_without_a_floor_is_a_node_fault() {
    let device = Device::published(60);

    let node = PoolNode::scripted(60, &[Answer::Refuse(ErrorCode::Stale)]);
    let (outcome, node) = refill(&device.profile, node).await;

    assert!(
        matches!(
            outcome,
            Err(RefillError::NodeFault(NodeFaultCause::NoCurrentReported))
        ),
        "{outcome:?}"
    );
    assert_eq!(node.batches.len(), 1);
    assert_eq!(device.held().len(), 60);
}

#[tokio::test]
async fn a_second_stale_answer_to_the_batch_signed_again_is_a_node_fault() {
    let device = Device::published(60);
    let before = device.held();

    let node = PoolNode::scripted(60, &[Answer::Stale(7), Answer::Stale(9)]);
    let (outcome, node) = refill(&device.profile, node).await;

    assert!(
        matches!(
            outcome,
            Err(RefillError::NodeFault(NodeFaultCause::StaleAfterResign))
        ),
        "{outcome:?}"
    );
    assert_eq!(node.batches.len(), 2, "one re-sign and no more");
    assert_eq!(device.held(), before, "both batches' keys left");
    assert_eq!(device.highest_sent(PEER), Some(8));
}

#[tokio::test]
async fn stale_to_the_batch_sent_again_drops_it_and_signs_a_new_one_above_the_floor() {
    let device = Device::published(60);
    let before = device.held();
    let (_, lost) = refill(&device.profile, PoolNode::answering(60, Answer::TimedOut)).await;
    let kept = lost.batches[0].clone();

    let node = PoolNode::scripted(60, &[Answer::Stale(5)]);
    let (outcome, node) = refill(&device.profile, node).await;

    assert_eq!(
        outcome.unwrap(),
        Refilled {
            keys: 40,
            receipt: receipt(100, 0)
        }
    );
    assert_eq!(node.batches[0], kept, "the kept bytes go first");
    assert_eq!(node.batches[1].sequence, 6);
    assert_eq!(
        device.held(),
        sorted([before, ids_of(&node.batches[1])].concat())
    );
}

// ---- the keys that left the pool of the node -----------------------------------------

#[tokio::test]
async fn keys_the_node_gave_out_are_stamped_at_the_time_of_the_answer_and_wiped_after_30_days() {
    let device = Device::published(100);

    // The node gave out its 30 oldest keys: it reports 70.
    let (outcome, _) = refill(&device.profile, PoolNode::holding(70)).await;

    assert_eq!(outcome.unwrap().receipt, receipt(70, 0));
    let mut gone = device.first_batch[..30].to_vec();
    gone.sort_unstable();
    assert_eq!(
        device.retired(),
        gone.iter().map(|&id| (id, START)).collect::<Vec<_>>(),
        "the oldest 30, stamped at the answer"
    );
    assert_eq!(device.held().len(), 100, "kept for 30 days");
    assert_eq!(
        sorted(device.ledger().all_ids()),
        sorted(device.first_batch[30..].to_vec())
    );

    let device = device.settled_at(START + KEEP_SECONDS - 1);
    assert_eq!(device.held().len(), 100, "one second before the 30 days");
    let device = device.settled_at(START + KEEP_SECONDS);
    assert_eq!(
        device.held(),
        sorted(device.first_batch[30..].to_vec()),
        "the 30 stamped keys are wiped"
    );

    let (outcome, node) = refill(&device.profile, PoolNode::holding(70)).await;

    assert_eq!(outcome.unwrap().keys, 30);
    assert!(
        ids_of(&node.batches[0]).iter().all(|id| !gone.contains(id)),
        "a wiped id is never drawn again"
    );
}

#[tokio::test]
async fn a_pool_that_still_holds_every_key_stamps_nothing() {
    let device = Device::published(100);

    refill(&device.profile, PoolNode::holding(100))
        .await
        .0
        .unwrap();

    assert_eq!(device.retired().len(), 0);
}

/// How many writes of the records the step of the silent nodes attempts on
/// `device` at its wall clock.
fn writes_attempted_by_the_silent_step(device: &Device) -> usize {
    let attempts = Rc::new(Cell::new(0));
    let counted = Rc::clone(&attempts);
    let _hook = set_between_read_and_replace(move || counted.set(counted.get() + 1));
    device.profile.stamp_silent_prekeys(PUBLIC).unwrap();
    attempts.get()
}

#[test]
fn the_silent_step_writes_only_when_a_node_is_silent() {
    let answered = Device::published(100);
    assert_eq!(writes_attempted_by_the_silent_step(&answered), 0);

    let silent = Device::published(100).reopened_at(START + KEEP_SECONDS + 1);
    assert_eq!(writes_attempted_by_the_silent_step(&silent), 1);
}

#[tokio::test]
async fn opening_the_profile_stamps_nothing_however_long_the_node_was_silent() {
    let device = Device::published(100).reopened_at(START + 100 * KEEP_SECONDS);

    assert_eq!(device.retired().len(), 0);
    assert_eq!(device.held().len(), 100);
}

#[tokio::test]
async fn a_node_that_gave_no_answer_for_30_days_has_all_its_keys_stamped_at_the_step_after_the_refills()
 {
    let device = Device::published(100).reopened_at(START + KEEP_SECONDS - 1);
    device.profile.stamp_silent_prekeys(PUBLIC).unwrap();
    assert_eq!(device.retired().len(), 0, "one second short of 30 days");

    let device = device.reopened_at(START + KEEP_SECONDS);
    // The refill at this open did not get an answer: nothing refreshed the time.
    let (outcome, _) = refill(&device.profile, PoolNode::answering(100, Answer::TimedOut)).await;
    assert!(outcome.is_err());
    device.profile.stamp_silent_prekeys(PUBLIC).unwrap();

    assert_eq!(device.retired().len(), 100, "every key is stamped");
    assert!(
        device
            .retired()
            .iter()
            .all(|&(_, stamp)| stamp == START + KEEP_SECONDS),
        "at the time of the step"
    );
    assert_eq!(device.ledger().all_ids().len(), 0, "and out of the ledger");
    assert_eq!(device.held().len(), 100, "kept 30 days more");

    let device = device.settled_at(START + 2 * KEEP_SECONDS - 1);
    assert_eq!(device.held().len(), 100);
    let device = device.settled_at(START + 2 * KEEP_SECONDS);
    assert_eq!(device.held().len(), 0, "the silent node's keys are wiped");
}

#[tokio::test]
async fn a_node_that_answers_at_the_open_after_a_long_silence_is_not_stamped() {
    let device = Device::published(100).reopened_at(START + 31 * 24 * 3600);

    let (outcome, _) = refill(&device.profile, PoolNode::holding(100)).await;
    outcome.unwrap();
    device.profile.stamp_silent_prekeys(PUBLIC).unwrap();

    assert_eq!(device.retired().len(), 0, "the answer refreshed the time");
    let device = device.settled_at(START + 70 * 24 * 3600);
    assert_eq!(device.held().len(), 100, "so nothing is wiped later");
}

#[tokio::test]
async fn a_clock_that_gives_no_time_stamps_no_silent_node() {
    let device = Device::published(100).reopened_at(0);

    device.profile.stamp_silent_prekeys(PUBLIC).unwrap();

    assert_eq!(device.retired().len(), 0);
}

#[tokio::test]
async fn a_clock_set_back_before_the_last_answer_stamps_no_silent_node() {
    let device = Device::published(100).reopened_at(START - 1);

    device.profile.stamp_silent_prekeys(PUBLIC).unwrap();

    assert_eq!(device.retired().len(), 0);
}

#[tokio::test]
async fn a_profile_that_holds_no_private_prekeys_has_no_silent_node() {
    let device = Device::empty();

    device.profile.stamp_silent_prekeys(PUBLIC).unwrap();
}

#[tokio::test]
async fn a_full_pool_is_refilled_only_after_the_retired_keys_are_wiped_at_30_days() {
    let device = Device::published(100);
    let held = device.held();
    let retired = held[..40].to_vec();
    let list = RetiredList::default()
        .with_added(&retired, &held)
        .stamped(START, &held);
    let stored = StoredRetired::read(&device.profile.database).unwrap();
    let record = StoredRetired::encoded(&list).unwrap();
    device
        .profile
        .database
        .transaction(|transaction| -> Result<(), StoreError> {
            stored.write_in(transaction, record.as_deref())
        })
        .unwrap();

    let device = device.settled_at(START + KEEP_SECONDS - 1);
    let (outcome, node) = refill(&device.profile, PoolNode::holding(100)).await;
    assert_eq!(
        outcome.unwrap().keys,
        0,
        "one second before the 30 days: no room"
    );
    assert_eq!(node.batches[0].one_time_prekeys.len(), 0);
    assert_eq!(device.held(), held, "nothing is deleted to make room");

    let device = device.settled_at(START + KEEP_SECONDS);
    assert_eq!(device.held().len(), 60, "the 40 retired keys are wiped");
    let (outcome, node) = refill(&device.profile, PoolNode::holding(60)).await;

    assert_eq!(outcome.unwrap().keys, 40);
    assert!(
        ids_of(&node.batches[0])
            .iter()
            .all(|id| !retired.contains(id)),
        "a wiped id is never drawn again"
    );
    assert_eq!(device.held().len(), 100);
}
