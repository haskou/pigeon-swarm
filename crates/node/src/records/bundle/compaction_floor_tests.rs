// SPDX-License-Identifier: AGPL-3.0-only
//! The floor rows of a key that a checkpoint floor drops from the join (spec
//! §4.9.10, row D22; ADR 0014 section 2.6.1 (c)): they are deleted in the
//! commit that drops the key, so the rows stay bounded by the entries of the
//! join, and a bundle of that key is then refused because no list the node
//! holds lists it. A key the floor does not drop keeps its rows.
//!
//! The timeline, for Alice: K (id 1, first listed at v1), L (id 2, at v3), J
//! (id 4, at v4) and M (id 3, at v16).

use rusqlite::params;

use super::test_support::{Device, Node, bundle_bytes};
use super::{BundlePublishOutcome, BundleStore as _};
use crate::records::device_list::DeviceListStore as _;
use crate::records::device_list::PublishOutcome;
use crate::records::device_list::checkpoint_lists::{checkpoint_list, live, tombstone};
use crate::records::refusal::Refusal;

struct Devices {
    k: Device,
    l: Device,
    j: Device,
    m: Device,
}

impl Devices {
    fn new() -> Self {
        Self {
            k: Device::new(1),
            l: Device::new(2),
            j: Device::new(4),
            m: Device::new(3),
        }
    }
}

/// Whether `device` of Alice has a floor row in the file.
fn has_floor_row(node: &Node, device: &Device) -> bool {
    let count: i64 = node
        .raw()
        .query_row(
            "SELECT count(*) FROM device_floors WHERE account_id = ?1 AND device_key = ?2",
            params![
                node.alice.account_id_bytes().as_slice(),
                device.public.serialize().as_slice()
            ],
            |row| row.get(0),
        )
        .unwrap();
    count == 1
}

/// Publishes a list of Alice that must be accepted.
fn accept(node: &Node, record: &[u8]) {
    let outcome = node.lists.publish(record).unwrap();
    assert!(
        matches!(outcome, PublishOutcome::Accepted { .. }),
        "setup list was not accepted: {outcome:?}"
    );
}

/// v5 lists K, L and J, and each of them publishes a bundle (its floor row);
/// v10 revokes K and J (their bundles are purged, their floor rows stay).
fn node_with_revoked_k_and_j(devices: &Devices) -> Node {
    let node = Node::new();
    accept(
        &node,
        &checkpoint_list(
            &node.alice,
            5,
            0,
            0,
            &[
                live(1, devices.k.public, 1),
                live(2, devices.l.public, 3),
                live(4, devices.j.public, 4),
            ],
        ),
    );
    node.publish_bundle(&devices.k, 7);
    node.publish_bundle(&devices.l, 4);
    node.publish_bundle(&devices.j, 2);
    accept(
        &node,
        &checkpoint_list(
            &node.alice,
            10,
            0,
            0,
            &[
                tombstone(1, devices.k.public, 1),
                live(2, devices.l.public, 3),
                tombstone(4, devices.j.public, 4),
            ],
        ),
    );
    assert!(
        has_floor_row(&node, &devices.k) && has_floor_row(&node, &devices.j),
        "the purge keeps the floor rows of a revoked key (ADR 0014 section 2.6.1 (d))"
    );
    node
}

/// The checkpoint v20 with `floor`: K's tombstone (first listed at v1) is
/// dropped, J's (at v4) is kept when the floor is 4.
fn checkpoint(node: &Node, devices: &Devices, floor: u64) -> Vec<u8> {
    checkpoint_list(
        &node.alice,
        20,
        floor,
        1,
        &[
            live(2, devices.l.public, 3),
            tombstone(4, devices.j.public, 4),
            live(3, devices.m.public, 16),
        ],
    )
}

#[test]
fn the_floor_rows_of_a_key_the_floor_drops_are_deleted_in_the_commit_that_drops_it() {
    let devices = Devices::new();
    let node = node_with_revoked_k_and_j(&devices);

    accept(&node, &checkpoint(&node, &devices, 4));

    assert!(
        !has_floor_row(&node, &devices.k),
        "K is absent from the join: its floor row goes in that commit (row D22)"
    );
    assert!(
        has_floor_row(&node, &devices.j),
        "J's tombstone is at the floor, not below it: its row stays"
    );
    assert!(
        has_floor_row(&node, &devices.l),
        "a listed key keeps its row"
    );
}

#[test]
fn a_bundle_of_a_key_the_floor_dropped_is_refused_and_writes_no_floor_row() {
    let devices = Devices::new();
    let node = node_with_revoked_k_and_j(&devices);
    accept(&node, &checkpoint(&node, &devices, 4));

    let outcome = node
        .store
        .publish_bundle(&bundle_bytes(&node.alice, &devices.k, 8))
        .unwrap();

    assert_eq!(
        outcome,
        BundlePublishOutcome::Refused(Refusal::DeviceNotActive)
    );
    assert!(!has_floor_row(&node, &devices.k), "no row comes back");
}

#[test]
fn the_floor_rows_of_a_key_dropped_by_a_conflict_lesson_are_deleted_in_that_commit() {
    let devices = Devices::new();
    let node = Node::new();
    // v18 lists K (at v1), L and J (at v4); v19 serves J revoked.
    accept(
        &node,
        &checkpoint_list(
            &node.alice,
            18,
            0,
            0,
            &[
                live(1, devices.k.public, 1),
                live(2, devices.l.public, 3),
                live(4, devices.j.public, 4),
            ],
        ),
    );
    node.publish_bundle(&devices.k, 7);
    accept(
        &node,
        &checkpoint_list(
            &node.alice,
            19,
            0,
            0,
            &[
                live(1, devices.k.public, 1),
                live(2, devices.l.public, 3),
                tombstone(4, devices.j.public, 4),
            ],
        ),
    );
    // v20 lists J again under its original `added_at` (a revival, so
    // `CONFLICT`) and omits K below its floor 15: the lesson revokes K and
    // its floor drops it from the join.
    let conflict = checkpoint_list(
        &node.alice,
        20,
        15,
        1,
        &[
            live(2, devices.l.public, 3),
            live(4, devices.j.public, 4),
            live(3, devices.m.public, 16),
        ],
    );

    assert_eq!(
        node.lists.publish(&conflict).unwrap(),
        PublishOutcome::Conflict
    );

    let join = node
        .lists
        .join(&node.alice.account_id_bytes())
        .unwrap()
        .expect("the join is stored");
    assert_eq!(
        join.devices().status(&devices.k.public),
        None,
        "K is absent"
    );
    assert!(
        !has_floor_row(&node, &devices.k),
        "K left the join in the lesson's commit: its floor row goes with it"
    );
    assert_eq!(
        node.store
            .publish_bundle(&bundle_bytes(&node.alice, &devices.k, 8))
            .unwrap(),
        BundlePublishOutcome::Refused(Refusal::DeviceNotActive)
    );
}
