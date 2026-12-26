// SPDX-License-Identifier: AGPL-3.0-only
//! The wipe of a retired pair has no gate (spec 3.2.1 row P5): a device that
//! was removed after its rotation signs, sends and reads nothing, yet its
//! stamped retired pair and the seen base keys of that pair go by the late
//! rule, 60 days after the stamp and a day after the attempt that noted it.

use pigeon_core::registration::resign::SignedFloor;

use super::{
    BundleNode, DAY, Device, GRACE, PUBLIC, ROTATED, assert_rotated,
    planted::{late_note, plant_seen_row, seen_rows},
    remove_this_device,
};
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    profile::{pending_publication::signed_floor::StoredFloor, prekeys::rotation::RotationError},
};

/// The stamp plus 60 days, in seconds.
const LATE: u64 = ROTATED + 2 * GRACE;

#[tokio::test]
async fn a_removed_device_drops_its_stamped_retired_pair_by_the_late_rule() {
    let mut device = Device::published();
    let old = device.current();
    device.at(ROTATED);
    let (_, node) = device.step(BundleNode::confirming()).await;
    assert_rotated(&device, old, 2, ROTATED, &node);
    let seen = plant_seen_row(&device.profile, old, 1);
    remove_this_device(&device.profile);
    let record = device.record();
    let current = device.current();

    for at in [ROTATED + GRACE, LATE - 1, LATE, LATE + DAY - 1] {
        device = device.reopened_at(at);
        let node = attempt(&device).await;
        assert!(node.saw_nothing(), "a removed device sends nothing");
        assert_eq!(device.retired(), Some(old), "kept at {at}");
        assert_eq!(seen_rows(&device.profile), std::slice::from_ref(&seen));
        assert_eq!(late_note(&device.profile).is_some(), at >= LATE, "{at}");
    }

    let device = device.reopened_at(LATE + DAY);
    let node = attempt(&device).await;

    assert!(node.saw_nothing(), "a removed device sends nothing");
    assert_eq!(device.retired(), None, "the stamped pair is wiped");
    assert_eq!(
        seen_rows(&device.profile),
        [] as [String; 0],
        "with its seen base keys"
    );
    assert_eq!(device.current(), current, "no rotation");
    assert_eq!(device.record(), record, "the record stays");
    assert_eq!(device.signed_version(), 2, "nothing signed");
}

/// An attempt of the late rule, the first of an open, then the static step alone.
async fn attempt(device: &Device) -> BundleNode {
    device.profile.check_late_wipe();
    let mut directory = DirectoryClient::new(BundleNode::confirming());
    let used = device.profile.use_for_tests(PUBLIC);
    let _ = device
        .profile
        .keep_static_prekeys(&mut directory, &used)
        .await;
    directory.into_node()
}

/// The signing step itself refuses, with no refusal of the step before it: the
/// rotation of a due pair of a removed device signs and writes nothing. The
/// same call of a listed device signs, so the refusal is the removal's.
#[test]
fn static_prekey_rotation_signs_nothing_for_a_removed_device() {
    let rotate = |device: &Device| {
        let profile = &device.profile;
        let held = profile.held_static_pair().unwrap().unwrap();
        let floor = StoredFloor::read(profile, SignedFloor::NOTHING).unwrap();
        profile.rotate_and_keep(held, &floor)
    };
    let removed = Device::published();
    removed.at(ROTATED);
    remove_this_device(&removed.profile);
    let before = removed.snapshot();

    assert!(matches!(
        rotate(&removed),
        Err(RotationError::Sdk(SdkError::OwnDeviceRemoved))
    ));
    assert_eq!(removed.snapshot(), before);

    let listed = Device::published();
    listed.at(ROTATED);
    assert!(matches!(rotate(&listed), Ok(Some(_))));
}
