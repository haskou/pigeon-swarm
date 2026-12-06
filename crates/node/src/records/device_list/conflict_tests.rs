// SPDX-License-Identifier: AGPL-3.0-only
//! ADR 0014 section 2.13, "Lists refused as `CONFLICT`", the tests tagged
//! (node): v4 revokes K and lists J, v6 lists K and revokes J. The (crypto)
//! tests of the same section live in `pigeon-crypto`; the cases a conflict
//! list shares with a stale list are tables in `stale_tests`.

use pigeon_crypto::device_auth::DeviceAuthPublicKey;

use super::test_support::{Devices, node_with_bundles, revoking};
use super::{DeviceListStore as _, PublishOutcome};

#[test]
fn a_conflict_list_that_revokes_another_key_is_conflict_and_that_key_is_purged_at_once() {
    let devices = Devices::new();
    let node = node_with_bundles(&devices);
    let v4 = node.alice.device_list(4, &devices.v4());
    assert_eq!(node.publish(&v4), PublishOutcome::Accepted { version: 4 });
    assert_eq!(node.bundle_ids(), [3]);

    let v6 = node.alice.device_list(6, &devices.v6());
    // `CONFLICT` carries no `current`: the variant has none.
    assert_eq!(node.publish(&v6), PublishOutcome::Conflict);

    assert_eq!(node.floor(), Some(4));
    assert_eq!(node.served(), Some(v4));
    // J's bundle is gone in the same transaction, and J can no longer write.
    assert_eq!(node.bundle_ids(), Vec::<u8>::new());
    assert_eq!(
        node.bundles.calls(),
        [(2, devices.k.serialize()), (3, devices.j.serialize())]
    );
    assert!(!node.is_active(3, &devices.j));
    // K, which v6 tried to revive, stays revoked.
    assert!(!node.is_active(2, &devices.k));

    // The merge is accepted.
    let v7 = node
        .alice
        .device_list(7, &revoking(devices.v4(), &devices.j));
    assert_eq!(node.publish(&v7), PublishOutcome::Accepted { version: 7 });
}

#[test]
fn both_orders_end_with_the_same_revoked_set_and_the_same_active_devices() {
    let (devices, reversed) = (Devices::new(), Devices::new());
    let forward = node_with_bundles(&devices);
    let backward = node_with_bundles(&reversed);

    let (v4, v6) = (
        forward.alice.device_list(4, &devices.v4()),
        forward.alice.device_list(6, &devices.v6()),
    );
    assert_eq!(
        forward.publish(&v4),
        PublishOutcome::Accepted { version: 4 }
    );
    assert_eq!(forward.publish(&v6), PublishOutcome::Conflict);

    let (v4, v6) = (
        backward.alice.device_list(4, &reversed.v4()),
        backward.alice.device_list(6, &reversed.v6()),
    );
    assert_eq!(
        backward.publish(&v6),
        PublishOutcome::Accepted { version: 6 }
    );
    assert_eq!(backward.publish(&v4), PublishOutcome::Stale { current: 6 });

    for (node, devices) in [(&forward, &devices), (&backward, &reversed)] {
        let join = node
            .store
            .join(&node.alice.account_id_bytes())
            .unwrap()
            .unwrap();
        let mut revoked = join.devices().revoked();
        revoked.sort_by_key(DeviceAuthPublicKey::serialize);
        let mut expected = vec![devices.k, devices.j];
        expected.sort_by_key(DeviceAuthPublicKey::serialize);
        assert_eq!(revoked, expected);
        assert!(node.is_active(1, &devices.first));
        assert!(!node.is_active(2, &devices.k));
        assert!(!node.is_active(3, &devices.j));
        assert_eq!(node.bundle_ids(), Vec::<u8>::new());
    }
}

#[test]
fn a_conflict_list_with_nothing_new_to_revoke_changes_nothing() {
    let devices = Devices::new();
    let node = node_with_bundles(&devices);
    node.accept(&node.alice.device_list(4, &devices.v4()));
    let before = node.store.join(&node.alice.account_id_bytes()).unwrap();
    let state = node.join_state();

    // Lists K as active and revokes nothing the join lacks.
    let v6 = node.alice.device_list(6, &devices.all_listed());
    assert_eq!(node.publish(&v6), PublishOutcome::Conflict);

    assert_eq!(
        node.store.join(&node.alice.account_id_bytes()).unwrap(),
        before
    );
    assert_eq!(node.join_state(), state);
    assert_eq!(node.bundle_ids(), [3]);
}
