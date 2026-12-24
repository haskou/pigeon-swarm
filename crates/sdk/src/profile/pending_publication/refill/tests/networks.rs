// SPDX-License-Identifier: AGPL-3.0-only
//! The custody step per network (ADR 0014 section 2.6.1): a node's keys are
//! stamped silent only by a step of the network the node was last sent a batch
//! for, and only after that step sent a batch; the wipe of a due retired key
//! runs whatever else fails; and a node that lies burns a bounded number of ids.

use pigeon_core::registration::retired::KEEP_SECONDS;
use pigeon_proto::directory::ErrorCode;

use super::{
    Answer, Device, PEER, PUBLIC, PoolNode, RefillError, START, ids_of, public, refill, sorted,
    spend,
};
use crate::profile::prekeys::planted::wipe_what_is_due;
use crate::{
    profile::pending_publication::custody::{LEDGER_RECORD_NAME, is_damaged},
    test_network::network,
};

const OTHER_NODE: &[u8] = b"the node of the other network";
const PRIVATE: &[u8] = b"private";
const AFTER_31_DAYS: u64 = START + 31 * 24 * 3600;

fn private() -> pigeon_proto::identity_records::NetworkId {
    network(PRIVATE)
}

/// A device that holds 100 keys on [`PEER`] of `public` and 40 on
/// [`OTHER_NODE`] of `private`, both answered at [`START`].
async fn on_two_networks() -> Device {
    let device = Device::published(60);
    refill(&device.profile, PoolNode::holding(60))
        .await
        .0
        .unwrap();
    spend(&device.profile, &device.held()[..40]);
    let mut directory = crate::directory::DirectoryClient::new(PoolNode::at(OTHER_NODE, 60));
    let attempt = device
        .profile
        .refill_one_time_prekeys(&private(), &mut directory)
        .await;
    assert!(attempt.reached);
    assert_eq!(attempt.result.unwrap().keys, 40);
    device
}

#[tokio::test]
async fn the_first_step_after_a_31_day_close_stamps_nothing_of_the_other_network() {
    let device = on_two_networks().await.reopened_at(AFTER_31_DAYS);
    assert_eq!(device.held().len(), 100);

    device
        .profile
        .settle_prekey_custody(&private(), true)
        .unwrap();

    let stamped: Vec<u32> = device.retired().iter().map(|&(id, _)| id).collect();
    assert_eq!(
        stamped.len(),
        40,
        "only the 40 keys of the node of `private`"
    );
    assert!(
        stamped
            .iter()
            .all(|id| device.ledger().all_ids().iter().all(|kept| kept != id))
    );
    assert_eq!(
        device.ledger().nodes().len(),
        1,
        "the node of `public` stays"
    );
    assert_eq!(device.ledger().nodes()[0].peer_id, PEER);
    assert_eq!(device.ledger().nodes()[0].network, PUBLIC);

    // The step of `public` later takes the rest.
    device
        .profile
        .settle_prekey_custody(&public(), true)
        .unwrap();
    assert_eq!(device.retired().len(), 100);
}

#[tokio::test]
async fn a_step_that_sent_no_batch_stamps_nothing_however_long_the_silence() {
    let device = Device::published(100).reopened_at(AFTER_31_DAYS);

    device
        .profile
        .settle_prekey_custody(&public(), false)
        .unwrap();

    assert_eq!(device.retired().len(), 0);
    assert_eq!(device.ledger().nodes().len(), 1);
}

#[tokio::test]
async fn a_refill_that_stopped_before_the_wire_did_not_reach_a_node() {
    let device = Device::empty();
    let mut directory = crate::directory::DirectoryClient::new(PoolNode::holding(0));

    let attempt = device
        .profile
        .refill_one_time_prekeys(&public(), &mut directory)
        .await;

    assert!(!attempt.reached);
    assert!(matches!(attempt.result, Err(RefillError::NoHeldPrekeys)));
    assert_eq!(directory.into_node().batches.len(), 0);
}

#[tokio::test]
async fn a_refill_that_sent_a_batch_reached_the_node_whatever_it_answered() {
    for answer in [
        Answer::Store,
        Answer::TimedOut,
        Answer::Unexpected,
        Answer::Refuse(ErrorCode::QuotaExceeded),
    ] {
        let device = Device::published(60);
        let mut directory = crate::directory::DirectoryClient::new(PoolNode::answering(60, answer));
        let attempt = device
            .profile
            .refill_one_time_prekeys(&public(), &mut directory)
            .await;
        assert!(attempt.reached);
    }
}

#[tokio::test]
async fn a_node_no_step_sent_a_batch_is_never_stamped_until_one_does() {
    let device = Device::published_unattributed(100).reopened_at(AFTER_31_DAYS);
    assert_eq!(device.ledger().nodes()[0].network, Vec::<u8>::new());

    device
        .profile
        .settle_prekey_custody(&public(), true)
        .unwrap();
    assert_eq!(device.retired().len(), 0, "unattributed: not stamped");

    // A step that sends it a batch attributes it, even when no answer comes.
    let (outcome, _) = refill(&device.profile, PoolNode::answering(100, Answer::TimedOut)).await;
    assert!(outcome.is_err());
    assert_eq!(device.ledger().nodes()[0].network, PUBLIC);
    device
        .profile
        .settle_prekey_custody(&public(), true)
        .unwrap();
    assert_eq!(device.retired().len(), 100);
}

#[tokio::test]
async fn the_attribution_is_stored_before_the_batch_leaves() {
    use std::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };
    let device = Device::published_unattributed(60);
    let mut node = PoolNode::holding(60);
    node.suspended = true;
    let mut directory = crate::directory::DirectoryClient::new(node);
    let network = public();
    let mut refilling = pin!(
        device
            .profile
            .refill_one_time_prekeys(&network, &mut directory)
    );
    let mut context = Context::from_waker(Waker::noop());

    assert!(matches!(
        refilling.as_mut().poll(&mut context),
        Poll::Pending
    ));

    assert_eq!(device.ledger().nodes()[0].network, PUBLIC);
}

#[tokio::test]
async fn a_node_of_the_network_that_is_no_longer_its_intro_node_is_stamped_after_30_days() {
    let device = Device::published(100).reopened_at(AFTER_31_DAYS);

    // The step of `public` now talks to another intro node.
    let mut directory = crate::directory::DirectoryClient::new(PoolNode::at(OTHER_NODE, 100));
    let attempt = device
        .profile
        .refill_one_time_prekeys(&public(), &mut directory)
        .await;
    assert!(attempt.reached);
    device
        .profile
        .settle_prekey_custody(&public(), attempt.reached)
        .unwrap();

    assert_eq!(device.retired().len(), 100, "the old node's keys");
    assert!(
        device
            .retired()
            .iter()
            .all(|&(_, stamp)| stamp == AFTER_31_DAYS)
    );
}

#[tokio::test]
async fn a_damaged_ledger_still_wipes_the_retired_key_that_is_due() {
    let device = Device::published(100);
    refill(&device.profile, PoolNode::holding(70))
        .await
        .0
        .unwrap();
    let device = device.reopened_at(START + KEEP_SECONDS);
    assert_eq!(device.held().len(), 100, "30 stamped keys, due now");
    device
        .profile
        .database
        .put(LEDGER_RECORD_NAME, &[1, 0, 1])
        .unwrap();

    let error = device
        .profile
        .settle_prekey_custody(&public(), true)
        .unwrap_err();

    assert!(
        matches!(&error, RefillError::Profile(error) if is_damaged(error)),
        "{error:?}"
    );
    wipe_what_is_due(&device.profile);
    assert_eq!(
        device.held().len(),
        70,
        "the wipe ran and took the due keys"
    );
}

// ---- the ids a node that lies can make the device draw ------------------------------

/// The room a device has after 90 of its 100 keys were spent.
const ROOM: usize = 90;

/// A device with room for [`ROOM`] new keys and no key listed or retired.
fn device_with_room() -> Device {
    let device = Device::published(100);
    let held = device.held();
    spend(&device.profile, &held[..ROOM]);
    device
}

#[tokio::test]
async fn a_node_that_refuses_every_refill_draws_ids_once() {
    let device = device_with_room();
    let used_before = device.used_ids();
    let refuses = || PoolNode::answering(10, Answer::Refuse(ErrorCode::QuotaExceeded));

    let (outcome, first) = refill(&device.profile, refuses()).await;

    assert!(outcome.is_err());
    assert_eq!(
        device.used_ids() - used_before,
        ROOM,
        "the first refill draws"
    );
    let used_after_first = device.used_ids();
    let offered = first.batches[0].one_time_prekeys.clone();
    assert_eq!(offered.len(), ROOM);
    let own = device.highest_sent(PEER).unwrap();

    let (outcome, second) = refill(&device.profile, refuses()).await;

    assert!(outcome.is_err());
    assert_eq!(second.batches.len(), 1);
    assert_eq!(
        second.batches[0].one_time_prekeys, offered,
        "the same pairs in the same order"
    );
    assert_eq!(second.batches[0].sequence, own + 1);
    assert_eq!(device.used_ids(), used_after_first, "no id drawn again");
    assert_eq!(
        sorted(device.retired_at(START)),
        sorted(ids_of(&first.batches[0])),
        "refused again, the keys are retired at the time of that answer"
    );
    assert_eq!(device.listed(), None);

    for round in 0..5 {
        let (outcome, node) = refill(&device.profile, refuses()).await;

        assert!(outcome.is_err());
        assert_eq!(node.batches[0].one_time_prekeys.len(), 0, "round {round}");
        assert_eq!(device.used_ids(), used_after_first, "round {round}");
        assert_eq!(device.held().len(), 100, "round {round}: no room is freed");
    }
}

#[tokio::test]
async fn a_node_that_always_says_stale_draws_ids_once() {
    let device = device_with_room();
    let used_before = device.used_ids();
    let stale = || PoolNode::answering(10, Answer::Stale(7));

    let (outcome, first) = refill(&device.profile, stale()).await;

    assert!(outcome.is_err());
    assert_eq!(first.batches.len(), 2, "the batch and one signing again");
    assert_eq!(
        first.batches[1].one_time_prekeys, first.batches[0].one_time_prekeys,
        "the same pairs in the same order"
    );
    assert_eq!(first.batches[0].sequence, 2);
    assert_eq!(first.batches[1].sequence, 8, "max(own, current) + 1");
    assert_eq!(device.used_ids() - used_before, ROOM, "drawn once");
    let used_after_first = device.used_ids();

    for round in 0..5 {
        let (outcome, node) = refill(&device.profile, stale()).await;

        assert!(outcome.is_err());
        assert_eq!(device.used_ids(), used_after_first, "round {round}");
        assert_eq!(device.held().len(), 100, "round {round}");
        assert!(
            node.batches
                .iter()
                .skip(1)
                .all(|batch| batch.one_time_prekeys.is_empty()),
            "round {round}: only the first request can carry keys"
        );
    }
}

/// The answers a node can give, each as a node that always gives it.
fn every_answer() -> Vec<(&'static str, Answer)> {
    vec![
        ("refused", Answer::Refuse(ErrorCode::QuotaExceeded)),
        ("stale in the window", Answer::Stale(10)),
        ("stale beyond the window", Answer::Stale(1_000_000)),
        ("a report that adds none", Answer::RejectsAll),
        (
            "a report that cannot be true",
            Answer::Report {
                stored: 0,
                rejected: 0,
            },
        ),
        ("stored", Answer::Store),
        ("a timeout", Answer::TimedOut),
        ("internal", Answer::Refuse(ErrorCode::Internal)),
        ("an answer of another kind", Answer::Unexpected),
    ]
}

#[tokio::test]
async fn whatever_a_node_answers_no_refill_frees_room() {
    let kinds = every_answer();
    // Two runs, each answering every kind once: one starts with a refusal, one with a timeout.
    for start in [0, 6] {
        let device = device_with_room();
        let used_before = device.used_ids();
        let mut first_growth = None;

        for round in 0..kinds.len() {
            let (name, answer) = kinds[(start + round) % kinds.len()];
            let _ = refill(&device.profile, PoolNode::answering(10, answer)).await;

            let growth = device.used_ids() - used_before;
            let first = *first_growth.get_or_insert(growth);
            assert_eq!(growth, first, "start {start}, round {round}, after {name}");
            assert!(growth <= ROOM, "start {start}, round {round}");
        }
    }
}

#[tokio::test]
async fn a_key_spent_between_refills_makes_room_for_one_draw_only() {
    let device = device_with_room();
    let refuses = || PoolNode::answering(10, Answer::Refuse(ErrorCode::QuotaExceeded));
    refill(&device.profile, refuses()).await.0.unwrap_err();
    let used_after_first = device.used_ids();

    // Five of the listed keys are spent by first messages.
    let listed = device.listed().unwrap().1;
    spend(&device.profile, &listed[..5]);
    let (_, node) = refill(&device.profile, refuses()).await;

    assert_eq!(
        device.used_ids() - used_after_first,
        5,
        "one draw of the room"
    );
    assert_eq!(
        node.batches[0].one_time_prekeys.len(),
        ROOM,
        "85 offered, 5 new"
    );
}

#[tokio::test]
async fn the_room_comes_back_only_when_the_retired_keys_are_wiped() {
    let device = device_with_room();
    let refuses = || PoolNode::answering(10, Answer::Refuse(ErrorCode::QuotaExceeded));
    refill(&device.profile, refuses()).await.0.unwrap_err();
    refill(&device.profile, refuses()).await.0.unwrap_err();
    let used_after_second = device.used_ids();
    assert_eq!(device.retired().len(), ROOM);

    let device = device.settled_at(START + KEEP_SECONDS - 1);
    refill(&device.profile, refuses()).await.0.unwrap_err();
    assert_eq!(device.used_ids(), used_after_second, "one second short");

    let device = device.settled_at(START + KEEP_SECONDS);
    assert_eq!(
        device.held().len(),
        100 - ROOM,
        "the retired keys are wiped"
    );
    refill(&device.profile, refuses()).await.0.unwrap_err();
    assert_eq!(
        device.used_ids() - used_after_second,
        ROOM,
        "no more than the 90 that were wiped"
    );
}
