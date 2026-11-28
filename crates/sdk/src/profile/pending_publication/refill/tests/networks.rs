// SPDX-License-Identifier: AGPL-3.0-only
//! The custody step per network (ADR 0014 section 2.6.1): a node's keys are
//! stamped silent only by a step of the network the node was last sent a batch
//! for, and only after that step sent a batch; the wipe of a due retired key
//! runs whatever else fails; and a node that lies burns a bounded number of ids.

use pigeon_net::directory::ErrorCode;
use pigeon_store::prekey_ids::UsedPrekeyIds;

use super::{Answer, Device, PEER, PUBLIC, PoolNode, RefillError, START, public, refill, spend};
use crate::{
    profile::pending_publication::{
        custody::{LEDGER_RECORD_NAME, is_damaged},
        retired::KEEP_SECONDS,
    },
    test_network::network,
};

const OTHER_NODE: &[u8] = b"the node of the other network";
const PRIVATE: &[u8] = b"private";
const AFTER_31_DAYS: u64 = START + 31 * 24 * 3600;

fn private() -> pigeon_proto::identity_records::NetworkId {
    network(PRIVATE)
}

fn used_ids(device: &Device) -> usize {
    UsedPrekeyIds::load(&device.profile.database).unwrap().len()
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
    assert_eq!(
        device.held().len(),
        70,
        "the wipe ran and took the due keys"
    );
}

#[tokio::test]
async fn a_node_that_always_says_stale_burns_at_most_two_batches_of_ids_per_refill() {
    let device = Device::published(100);
    let first = device.held();
    spend(&device.profile, &first[..90]);
    let used_before = used_ids(&device);

    let node = PoolNode::answering(10, Answer::Stale(7));
    let (outcome, node) = refill(&device.profile, node).await;

    assert!(outcome.is_err());
    assert_eq!(node.batches.len(), 2, "the batch and one re-sign");
    let burned = used_ids(&device) - used_before;
    assert_eq!(burned, 180, "two batches of the 90 keys of room");
    assert!(burned <= 200);
}

#[tokio::test]
async fn a_node_that_refuses_burns_at_most_one_batch_of_ids_per_refill() {
    let device = Device::published(100);
    let first = device.held();
    spend(&device.profile, &first[..90]);
    let used_before = used_ids(&device);

    let node = PoolNode::answering(10, Answer::Refuse(ErrorCode::QuotaExceeded));
    let (outcome, _) = refill(&device.profile, node).await;

    assert!(outcome.is_err());
    let burned = used_ids(&device) - used_before;
    assert_eq!(burned, 90);
    assert!(burned <= 100);
}
