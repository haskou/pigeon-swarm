// SPDX-License-Identifier: AGPL-3.0-only
//! ADR 0014 section 2.13, "Revival": v4 revokes key K, v6
//! lists K and never saw v4, in both orders of arrival. "Refused throughout"
//! means from the commit of the first signed list that revokes K to reach the
//! node, whatever its version.

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::device_list::DeviceSet;

use super::PublishOutcome;
use super::test_support::{Fixture, device, new_key, revoking, set_of};

/// Devices: `first` at id 1, `k` at id 2.
struct Devices {
    first: DeviceAuthPublicKey,
    k: DeviceAuthPublicKey,
}

impl Devices {
    fn new() -> Self {
        Self {
            first: new_key(),
            k: new_key(),
        }
    }

    fn both(&self) -> DeviceSet {
        set_of(&[(1, &self.first), (2, &self.k)])
    }

    fn k_revoked(&self) -> DeviceSet {
        revoking(self.both(), &self.k)
    }
}

/// The node holds v1 and a bundle for each device.
fn node_with_bundles(devices: &Devices) -> Fixture {
    let node = Fixture::new();
    let v1 = node.alice.device_list(1, &devices.both());
    assert_eq!(node.publish(&v1), PublishOutcome::Accepted { version: 1 });
    node.seed_bundle(1, &devices.first);
    node.seed_bundle(2, &devices.k);
    node
}

#[test]
fn v4_then_v6_refuses_v6_as_conflict_and_k_stays_refused_from_v4() {
    let devices = Devices::new();
    let node = node_with_bundles(&devices);
    let v4 = node.alice.device_list(4, &devices.k_revoked());
    let v6 = node.alice.device_list(6, &devices.both());

    assert_eq!(node.publish(&v4), PublishOutcome::Accepted { version: 4 });
    // K stops being the active holder at v4's commit, with its bundle.
    assert!(!node.is_active(2, &devices.k));
    assert_eq!(node.bundle_ids(), [1]);

    assert_eq!(node.publish(&v6), PublishOutcome::Conflict);
    assert_eq!(node.floor(), Some(4));
    assert_eq!(node.served(), Some(v4));
    assert!(!node.is_active(2, &devices.k));
    assert!(node.is_active(1, &devices.first));

    // The merge is accepted.
    let v7 = node.alice.device_list(7, &devices.k_revoked());
    assert_eq!(node.publish(&v7), PublishOutcome::Accepted { version: 7 });
    assert!(!node.is_active(2, &devices.k));
}

#[test]
fn v6_then_v4_accepts_k_in_between_then_learns_the_revocation_from_the_stale_v4() {
    let devices = Devices::new();
    let node = node_with_bundles(&devices);
    let v4 = node.alice.device_list(4, &devices.k_revoked());
    let v6 = node.alice.device_list(6, &devices.both());

    assert_eq!(node.publish(&v6), PublishOutcome::Accepted { version: 6 });
    // Control: the node has not been told yet, so K is still the writer.
    assert!(node.is_active(2, &devices.k));
    assert_eq!(node.bundle_ids(), [1, 2]);
    assert_eq!(node.bundles.call_count(), 0);

    assert_eq!(node.publish(&v4), PublishOutcome::Stale { current: 6 });
    assert_eq!(node.floor(), Some(6));
    assert_eq!(node.served(), Some(v6));
    // K's bundle is gone in the same transaction, and K can no longer write.
    assert_eq!(node.bundle_ids(), [1]);
    assert_eq!(node.bundles.calls(), [(2, devices.k.serialize())]);
    assert!(!node.is_active(2, &devices.k));

    // A v8 that lists K is refused, and the merge v7 is accepted.
    let v8 = node.alice.device_list(8, &devices.both());
    assert_eq!(node.publish(&v8), PublishOutcome::Conflict);
    let v7 = node.alice.device_list(7, &devices.k_revoked());
    assert_eq!(node.publish(&v7), PublishOutcome::Accepted { version: 7 });
    assert!(!node.is_active(2, &devices.k));
}

#[test]
fn the_merge_after_either_order_keeps_k_refused() {
    for v4_first in [true, false] {
        let devices = Devices::new();
        let node = node_with_bundles(&devices);
        let v4 = node.alice.device_list(4, &devices.k_revoked());
        let v6 = node.alice.device_list(6, &devices.both());
        let (first, second) = if v4_first { (&v4, &v6) } else { (&v6, &v4) };
        let _ = node.publish(first);
        let _ = node.publish(second);
        assert!(!node.is_active(2, &devices.k), "v4 first: {v4_first}");
        assert_eq!(node.bundle_ids(), [1], "v4 first: {v4_first}");
    }
}

#[test]
fn a_new_device_under_the_id_of_a_revoked_key_is_its_active_holder() {
    let devices = Devices::new();
    let node = node_with_bundles(&devices);
    let replacement = new_key();
    let mut next = devices.k_revoked();
    next.add(device(2), replacement).unwrap();

    let v2 = node.alice.device_list(2, &next);
    assert_eq!(node.publish(&v2), PublishOutcome::Accepted { version: 2 });

    assert!(node.is_active(2, &replacement));
    assert!(!node.is_active(2, &devices.k));
    // Only the key that lost the id is purged.
    assert_eq!(node.bundles.calls(), [(2, devices.k.serialize())]);
}
