// SPDX-License-Identifier: AGPL-3.0-only
//! The wipe of a retired pair has no gate (spec 3.2.1 row P5): a device that
//! was removed after its rotation signs and sends nothing, yet its stamped
//! retired pair and the seen base keys of that pair go when the grace ends.

use super::{BundleNode, Device, GRACE, ROTATED, assert_rotated, remove_this_device};

/// The name prefix of the seen base keys in the store.
const SEEN_PREFIX: &str = "seen-base-key.v1.";

/// A seen base key of the pair with the ids `signed` and `kyber`, in the layout
/// of the store's `seen_base_keys` module.
fn seen_name(signed: u32, kyber: u32) -> String {
    format!(
        "{SEEN_PREFIX}{signed:08x}.{kyber:08x}.05{}",
        "01".repeat(32)
    )
}

#[tokio::test]
async fn a_removed_device_drops_its_stamped_retired_pair_when_the_grace_ends() {
    let device = Device::published();
    let old = device.current();
    device.at(ROTATED);
    let (_, node) = device.step(BundleNode::confirming()).await;
    assert_rotated(&device, old, 2, ROTATED, &node);
    let seen = seen_name(old.signed_prekey_id(), old.kyber_prekey_id());
    device.profile.database.put(&seen, &[1]).unwrap();
    remove_this_device(&device.profile);
    let record = device.record();
    let current = device.current();

    device.at(ROTATED + GRACE - 1);
    let (_, node) = device.step(BundleNode::confirming()).await;
    assert!(node.saw_nothing(), "a removed device sends nothing");
    assert_eq!(device.retired(), Some(old), "one second short");
    assert_eq!(
        device
            .profile
            .database
            .names_with_prefix(SEEN_PREFIX)
            .unwrap(),
        vec![seen.clone()]
    );

    device.at(ROTATED + GRACE);
    let (_, node) = device.step(BundleNode::confirming()).await;

    assert!(node.saw_nothing(), "a removed device sends nothing");
    assert_eq!(device.retired(), None, "the stamped pair is wiped");
    assert!(
        device
            .profile
            .database
            .names_with_prefix(SEEN_PREFIX)
            .unwrap()
            .is_empty(),
        "with its seen base keys"
    );
    assert_eq!(device.current(), current, "no rotation");
    assert_eq!(device.record(), record, "the record stays");
    assert_eq!(device.signed_version(), 2, "nothing signed");
}
