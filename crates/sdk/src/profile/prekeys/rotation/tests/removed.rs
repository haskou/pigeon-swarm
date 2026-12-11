// SPDX-License-Identifier: AGPL-3.0-only
//! The wipe of a retired pair has no gate (spec 3.2.1 row P5): a device that
//! was removed after its rotation signs and sends nothing, yet its stamped
//! retired pair and the seen base keys of that pair go when the grace ends.

use pigeon_core::registration::resign::SignedFloor;

use pigeon_core::base_key_list::{AccountBaseKeyCap, base_key_room};
use pigeon_crypto::hex;
use pigeon_crypto::session::seen_base_key::SeenBaseKey;
use pigeon_store::seen_base_keys::{self, BaseKeyEntry};

use super::{BundleNode, Device, GRACE, ROTATED, assert_rotated, remove_this_device};
use crate::{
    error::SdkError,
    profile::{pending_publication::signed_floor::StoredFloor, prekeys::rotation::RotationError},
};

/// The name prefix of the seen base keys in the store.
const SEEN_PREFIX: &str = "seen-base-key.v1.";

/// The name of the seen-base-key row of `entry`, in the layout of the store's `seen_base_keys`
/// module.
fn seen_name(entry: &BaseKeyEntry) -> String {
    format!(
        "{SEEN_PREFIX}{:08x}.{:08x}.{}",
        entry.signed_prekey_id(),
        entry.kyber_prekey_id(),
        hex::encode(entry.base_key())
    )
}

/// Lists a base key of the pair (`signed`, `kyber`) under an account of the test and stores its
/// seen-base-key row in the database of `device`, as a first message does; returns the name of
/// the row.
fn plant_seen_row(device: &Device, signed: u32, kyber: u32) -> String {
    let entry = BaseKeyEntry::of(&SeenBaseKey::for_tests(signed, kyber, 1).unwrap());
    let (account, cap) = ([7; 32], AccountBaseKeyCap::FULL);
    device
        .profile
        .database
        .transaction(|transaction| {
            let read = seen_base_keys::read_list_in(transaction, &account, cap)?;
            let room = base_key_room(cap, read).expect("the list has room");
            seen_base_keys::insert_listed_in(transaction, room, &entry)
        })
        .unwrap();
    seen_name(&entry)
}

#[tokio::test]
async fn a_removed_device_drops_its_stamped_retired_pair_when_the_grace_ends() {
    let device = Device::published();
    let old = device.current();
    device.at(ROTATED);
    let (_, node) = device.step(BundleNode::confirming()).await;
    assert_rotated(&device, old, 2, ROTATED, &node);
    let seen = plant_seen_row(&device, old.signed_prekey_id(), old.kyber_prekey_id());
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
