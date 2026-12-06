// SPDX-License-Identifier: AGPL-3.0-only
//! The answer to an identical retry of a batch (ADR 0014 section 2.6 rule 3):
//! the rejected count of the original batch, kept beside the body digest, so a
//! device never takes a key the node still pools for a rejected one.

use pigeon_proto::directory::limits::MAX_ONE_TIME_PREKEYS_PER_PUBLISH;
use rusqlite::params;

use super::PrekeyLimits;
use super::PrekeyPublishOutcome;
use crate::records::RecordStoreError;
use crate::records::bundle::BundleStore as _;
use crate::records::bundle::test_support::{
    Device, Node, fresh_keys, prefix, set_of, users_limits,
};

const SMALL_POOL: u32 = 3;

fn node_with_pool_of(pool_size: u32) -> (Node, Device) {
    let node = Node::with_limits(PrekeyLimits::new(10, 5, 200, pool_size).unwrap());
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    (node, device)
}

#[test]
fn an_identical_retry_answers_the_rejected_count_of_the_original_batch() {
    let (node, device) = node_with_pool_of(SMALL_POOL);
    let request = node.batch(&device, 1, fresh_keys(5));
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Stored {
            stored: 3,
            rejected: 2
        }
    );
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Identical {
            stored: 3,
            rejected: 2
        }
    );
}

#[test]
fn an_identical_retry_of_a_batch_that_lost_no_key_answers_no_rejected_key() {
    let (node, device) = node_with_pool_of(SMALL_POOL);
    let request = node.batch(&device, 1, fresh_keys(2));
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Stored {
            stored: 2,
            rejected: 0
        }
    );
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Identical {
            stored: 2,
            rejected: 0
        }
    );
}

#[test]
fn the_retry_after_a_served_key_keeps_the_original_rejected_count_and_the_new_pool_size() {
    let (node, device) = node_with_pool_of(SMALL_POOL);
    node.publish_bundle(&device, 1);
    let request = node.batch(&device, 1, fresh_keys(5));
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Stored {
            stored: 3,
            rejected: 2
        }
    );
    assert!(Node::handed_out(&node.fetch(1, Some(prefix(1)), 0)).is_some());
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Identical {
            stored: 2,
            rejected: 2
        }
    );
}

#[test]
fn the_rejected_count_of_a_full_size_batch_survives_a_restart() {
    let (node, device) = node_with_pool_of(SMALL_POOL);
    let request = node.batch(&device, 1, fresh_keys(MAX_ONE_TIME_PREKEYS_PER_PUBLISH));
    let rejected = u32::try_from(MAX_ONE_TIME_PREKEYS_PER_PUBLISH).unwrap() - SMALL_POOL;
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Stored {
            stored: SMALL_POOL,
            rejected
        }
    );
    let restarted = node.restarted_store(PrekeyLimits::new(10, 5, 200, SMALL_POOL).unwrap());
    assert_eq!(
        restarted.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Identical {
            stored: SMALL_POOL,
            rejected
        }
    );
}

#[test]
fn a_batch_the_full_pool_rejects_whole_keeps_the_count_at_the_batch_size_and_answers_it_on_retry() {
    let (node, device) = node_with_pool_of(SMALL_POOL);
    let _ = node
        .store
        .publish_prekeys(&node.batch(&device, 1, fresh_keys(3)))
        .unwrap();
    let whole = u32::try_from(MAX_ONE_TIME_PREKEYS_PER_PUBLISH).unwrap();
    let request = node.batch(&device, 2, fresh_keys(MAX_ONE_TIME_PREKEYS_PER_PUBLISH));
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Stored {
            stored: SMALL_POOL,
            rejected: whole
        }
    );
    assert_eq!(
        node.store.publish_prekeys(&request).unwrap(),
        PrekeyPublishOutcome::Identical {
            stored: SMALL_POOL,
            rejected: whole
        }
    );
}

#[test]
fn another_batch_at_the_same_sequence_is_stale_and_not_an_identical_retry() {
    let (node, device) = node_with_pool_of(SMALL_POOL);
    let original = node.batch(&device, 1, fresh_keys(5));
    let _ = node.store.publish_prekeys(&original).unwrap();
    let other = node.batch(&device, 1, fresh_keys(5));
    assert_eq!(
        node.store.publish_prekeys(&other).unwrap(),
        PrekeyPublishOutcome::Stale { current: 1 }
    );
}

#[test]
fn the_original_batch_is_no_identical_retry_once_a_later_batch_was_applied() {
    let (node, device) = node_with_pool_of(SMALL_POOL);
    let original = node.batch(&device, 1, fresh_keys(5));
    let _ = node.store.publish_prekeys(&original).unwrap();
    assert_eq!(
        node.store
            .publish_prekeys(&node.batch(&device, 2, fresh_keys(1)))
            .unwrap(),
        PrekeyPublishOutcome::Stored {
            stored: 3,
            rejected: 1
        }
    );
    assert_eq!(
        node.store.publish_prekeys(&original).unwrap(),
        PrekeyPublishOutcome::Stale { current: 2 }
    );
}

#[test]
fn a_later_batch_replaces_the_kept_rejected_count() {
    let (node, device) = node_with_pool_of(SMALL_POOL);
    let _ = node
        .store
        .publish_prekeys(&node.batch(&device, 1, fresh_keys(5)))
        .unwrap();
    let later = node.batch(&device, 2, fresh_keys(1));
    let _ = node.store.publish_prekeys(&later).unwrap();
    assert_eq!(
        node.store.publish_prekeys(&later).unwrap(),
        PrekeyPublishOutcome::Identical {
            stored: 3,
            rejected: 1
        }
    );
}

#[test]
fn a_kept_rejected_count_above_the_batch_size_is_a_corrupt_record() {
    let node = Node::with_limits(users_limits());
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    let request = node.batch(&device, 1, fresh_keys(2));
    let _ = node.store.publish_prekeys(&request).unwrap();
    node.raw()
        .execute(
            "UPDATE prekey_pools SET rejected = ?1",
            params![i64::try_from(MAX_ONE_TIME_PREKEYS_PER_PUBLISH + 1).unwrap()],
        )
        .unwrap();
    assert!(matches!(
        node.store.publish_prekeys(&request),
        Err(RecordStoreError::CorruptRecord)
    ));
}
