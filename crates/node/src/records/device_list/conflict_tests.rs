// SPDX-License-Identifier: AGPL-3.0-only
//! ADR 0014 section 2.13, "Lists refused as `CONFLICT`", the tests tagged
//! (node): v4 revokes K and lists J, v6 lists K and revokes J. The (crypto)
//! tests of the same section live in `pigeon-crypto`.

use std::sync::{Arc, Barrier};

use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::device_list::{DeviceSet, DeviceStatus};

use super::test_support::{
    Fixture, device, new_key, revoking, set_of, with_bad_classical_signature,
    with_bad_post_quantum_signature,
};
use super::{DeviceListStore as _, PublishOutcome};
use pigeon_crypto::device_auth::DeviceAuthPublicKey;

/// Devices: `first` at id 1, K at id 2, J at id 3.
struct Devices {
    first: DeviceAuthPublicKey,
    k: DeviceAuthPublicKey,
    j: DeviceAuthPublicKey,
}

impl Devices {
    fn new() -> Self {
        Self {
            first: new_key(),
            k: new_key(),
            j: new_key(),
        }
    }

    fn all_listed(&self) -> DeviceSet {
        set_of(&[(1, &self.first), (2, &self.k), (3, &self.j)])
    }

    /// v4: revokes K, lists J.
    fn v4(&self) -> DeviceSet {
        revoking(self.all_listed(), &self.k)
    }

    /// v6: lists K, revokes J.
    fn v6(&self) -> DeviceSet {
        revoking(self.all_listed(), &self.j)
    }
}

/// The node holds v1 with every device and a bundle for K and J.
fn node_with_bundles(devices: &Devices) -> Fixture {
    let node = Fixture::new();
    node.accept(&node.alice.device_list(1, &devices.all_listed()));
    node.seed_bundle(2, &devices.k);
    node.seed_bundle(3, &devices.j);
    node
}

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

#[test]
fn a_conflict_list_with_a_broken_signature_is_invalid_and_teaches_nothing() {
    let devices = Devices::new();
    let node = node_with_bundles(&devices);
    node.accept(&node.alice.device_list(4, &devices.v4()));
    let state = node.join_state();
    let v6 = node.alice.device_list(6, &devices.v6());

    for broken in [
        with_bad_classical_signature(&v6),
        with_bad_post_quantum_signature(&v6),
    ] {
        assert_eq!(
            node.publish(&broken),
            PublishOutcome::Invalid(RecordError::InvalidSignature)
        );
    }

    assert_eq!(node.join_state(), state);
    assert!(node.is_active(3, &devices.j));
    assert_eq!(node.bundle_ids(), [3]);
}

#[test]
fn a_conflict_list_takes_its_tombstones_and_nothing_else() {
    let (devices, added, unknown) = (Devices::new(), new_key(), new_key());
    let node = node_with_bundles(&devices);
    node.accept(&node.alice.device_list(4, &devices.v4()));

    // v6 revives K and revokes J, lists a key the node never saw, and revokes
    // another key the node never saw.
    let mut v6 = devices.v6();
    v6.add(device(9), added).unwrap();
    v6.add(device(8), unknown).unwrap();
    v6.revoke(&unknown).unwrap();
    assert_eq!(
        node.publish(&node.alice.device_list(6, &v6)),
        PublishOutcome::Conflict
    );

    let join = node
        .store
        .join(&node.alice.account_id_bytes())
        .unwrap()
        .unwrap();
    assert_eq!(join.version(), 4);
    assert_eq!(join.devices().status(&added), None);
    assert_eq!(
        join.devices().status(&unknown),
        Some(DeviceStatus::Revoked(device(8)))
    );
    assert_eq!(
        join.devices().status(&devices.k),
        Some(DeviceStatus::Revoked(device(2)))
    );
    assert_eq!(
        join.devices().status(&devices.j),
        Some(DeviceStatus::Revoked(device(3)))
    );
    assert!(node.is_active(1, &devices.first));
}

#[test]
fn two_concurrent_conflict_lists_with_the_same_tombstone_apply_it_once() {
    let devices = Devices::new();
    let node = node_with_bundles(&devices);
    node.accept(&node.alice.device_list(4, &devices.v4()));
    let v6 = node.alice.device_list(6, &devices.v6());

    let handles = [
        Arc::new(node.another_handle()),
        Arc::new(node.another_handle()),
    ];
    let start = Arc::new(Barrier::new(handles.len()));
    let workers: Vec<_> = handles
        .into_iter()
        .map(|handle| {
            let (start, v6) = (Arc::clone(&start), v6.clone());
            std::thread::spawn(move || {
                start.wait();
                handle.publish(&v6).unwrap()
            })
        })
        .collect();
    for worker in workers {
        assert_eq!(worker.join().unwrap(), PublishOutcome::Conflict);
    }

    // K at v4, J once.
    assert_eq!(
        node.bundles.calls(),
        [(2, devices.k.serialize()), (3, devices.j.serialize())]
    );
}

#[test]
fn a_learned_conflict_tombstone_survives_a_restart() {
    let devices = Devices::new();
    let node = node_with_bundles(&devices);
    node.accept(&node.alice.device_list(4, &devices.v4()));
    let v6 = node.alice.device_list(6, &devices.v6());
    assert_eq!(node.publish(&v6), PublishOutcome::Conflict);

    let restarted = node.another_handle();
    assert!(
        restarted
            .active_device(&node.alice.account_id_bytes(), device(3))
            .unwrap()
            .is_none()
    );
    // The replay is a conflict again and learns nothing more.
    assert_eq!(restarted.publish(&v6).unwrap(), PublishOutcome::Conflict);
    assert_eq!(node.bundles.calls().len(), 2);
}
