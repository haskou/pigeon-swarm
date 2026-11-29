// SPDX-License-Identifier: AGPL-3.0-only
//! Tombstone compaction at a node across a restart (spec §3.10.4 points 7.5
//! and 7.7, §4.9.4, row D22): the stored join keeps the checkpoint, so a node
//! that was restarted after a compaction admits no dropped key and still
//! refuses a list that drops a tombstone without a checkpoint.
//!
//! The timeline, for Alice:
//!
//! - v5: K listed (id 1, first listed at v1), L listed (id 2, at v3);
//! - v10: K revoked;
//! - v20: the checkpoint, floor 15 and one dropped tombstone (K's); L
//!   listed, M listed (id 3, at v16).

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::device_list::DeviceStatus;

use super::checkpoint_lists::{checkpoint_list, live, tombstone};
use super::test_support::{Fixture, device, new_key};
use super::{DeviceListStore as _, PublishOutcome};

struct Keys {
    k: DeviceAuthPublicKey,
    l: DeviceAuthPublicKey,
    m: DeviceAuthPublicKey,
}

impl Keys {
    fn new() -> Self {
        Self {
            k: new_key(),
            l: new_key(),
            m: new_key(),
        }
    }
}

/// A node that took v5, v10 and the checkpoint v20 of the timeline.
fn node_after_the_checkpoint(keys: &Keys) -> Fixture {
    let node = Fixture::new();
    node.accept(&checkpoint_list(
        &node.alice,
        5,
        0,
        0,
        &[live(1, keys.k, 1), live(2, keys.l, 3)],
    ));
    node.accept(&checkpoint_list(
        &node.alice,
        10,
        0,
        0,
        &[tombstone(1, keys.k, 1), live(2, keys.l, 3)],
    ));
    node.accept(&checkpoint_list(
        &node.alice,
        20,
        15,
        1,
        &[live(2, keys.l, 3), live(3, keys.m, 16)],
    ));
    node
}

#[test]
fn the_stored_join_keeps_the_checkpoint_and_the_added_at_values_across_a_restart() {
    let keys = Keys::new();
    let node = node_after_the_checkpoint(&keys);

    let restarted = node.another_handle();
    let join = restarted
        .join(&node.alice.account_id_bytes())
        .unwrap()
        .expect("the join is stored");

    assert_eq!(join.version(), 20);
    assert_eq!(join.devices().floor(), 15, "the floor is stored");
    assert_eq!(join.devices().compacted_count(), 1, "the count is stored");
    assert_eq!(join.devices().added_at(&keys.l), Some(3));
    assert_eq!(join.devices().added_at(&keys.m), Some(16));
    assert_eq!(
        join.devices().status(&keys.k),
        None,
        "the dropped key is absent (row D22)"
    );
}

#[test]
fn a_restart_after_a_compaction_admits_no_dropped_key() {
    let keys = Keys::new();
    let node = node_after_the_checkpoint(&keys);
    let restarted = node.another_handle();
    let relisting_k = checkpoint_list(
        &node.alice,
        21,
        15,
        1,
        &[live(1, keys.k, 1), live(2, keys.l, 3), live(3, keys.m, 16)],
    );

    let outcome = restarted.publish(&relisting_k).unwrap();

    assert_eq!(
        outcome,
        PublishOutcome::Conflict,
        "K under its original added_at is revoked by the held floor"
    );
    let holder = restarted
        .active_device(&node.alice.account_id_bytes(), device(1))
        .unwrap();
    assert!(
        holder.is_none_or(|holder| holder.key() != &keys.k),
        "K never holds an id again"
    );
}

#[test]
fn after_a_restart_a_compacted_key_listed_again_at_or_above_the_floor_is_a_new_listing() {
    let keys = Keys::new();
    let node = node_after_the_checkpoint(&keys);
    let restarted = node.another_handle();
    let new_listing = checkpoint_list(
        &node.alice,
        22,
        15,
        1,
        &[live(1, keys.k, 22), live(2, keys.l, 3), live(3, keys.m, 16)],
    );

    let outcome = restarted.publish(&new_listing).unwrap();

    assert_eq!(outcome, PublishOutcome::Accepted { version: 22 });
    let join = restarted
        .join(&node.alice.account_id_bytes())
        .unwrap()
        .expect("the join is stored");
    assert_eq!(
        join.devices().status(&keys.k),
        Some(DeviceStatus::Active(device(1)))
    );
    assert_eq!(join.devices().added_at(&keys.k), Some(22));
}

#[test]
fn after_a_restart_a_list_that_drops_a_tombstone_without_a_checkpoint_is_conflict() {
    let keys = Keys::new();
    let node = Fixture::new();
    node.accept(&checkpoint_list(
        &node.alice,
        5,
        0,
        0,
        &[live(1, keys.k, 1), live(2, keys.l, 3)],
    ));
    node.accept(&checkpoint_list(
        &node.alice,
        10,
        0,
        0,
        &[tombstone(1, keys.k, 1), live(2, keys.l, 3)],
    ));
    let restarted = node.another_handle();
    let dropping_k = checkpoint_list(&node.alice, 12, 0, 0, &[live(2, keys.l, 3)]);

    let outcome = restarted.publish(&dropping_k).unwrap();

    assert_eq!(
        outcome,
        PublishOutcome::Conflict,
        "K's tombstone is at or above the list's floor 0: it may not be dropped"
    );
    assert_eq!(node.floor(), Some(10), "the refused list is not stored");
}
