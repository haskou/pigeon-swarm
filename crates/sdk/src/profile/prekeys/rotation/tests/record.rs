// SPDX-License-Identifier: AGPL-3.0-only
//! The record `prekeys.rotation.v1` (spec 3.2.1 rows P1 and P2) in the step: a
//! damaged record is the typed malformed-record error and a retired pair held
//! without its record is its own error, and in both nothing is sent or written.
//! The layout and the strict reader are tested in `pigeon-core`.

use super::super::{RECORD_NAME, RotationError};
use super::{BUNDLE, BundleNode, Device, OTHER, ROTATED, assert_rotated, held_of};
use crate::{
    directory::DirectoryClient,
    profile::{ProfileError, StoredRecord},
};

#[test]
fn the_record_is_stored_under_its_frozen_name() {
    assert_eq!(RECORD_NAME, "prekeys.rotation.v1");
}

// ---- the step over a damaged or missing record ------------------------------------

#[tokio::test]
async fn a_damaged_record_stops_the_step_with_a_typed_error_and_nothing_is_sent_or_written() {
    let device = Device::published();
    let old = device.current();
    device.at(ROTATED);
    let (_, node) = device.step(BundleNode::confirming()).await;
    assert_rotated(&device, old, 2, ROTATED, &node);
    let mut damaged = device.record().unwrap();
    damaged[0] = 2;
    device.profile.database.put(RECORD_NAME, &damaged).unwrap();
    let before = device.snapshot();

    let (result, node) = device.step(BundleNode::confirming()).await;

    assert!(
        matches!(
            result,
            Err(RotationError::Profile(ProfileError::StoredRecordMalformed(
                StoredRecord::RotationRecord
            )))
        ),
        "{result:?}"
    );
    assert!(node.saw_nothing());
    assert_eq!(device.snapshot(), before);
}

#[tokio::test]
async fn a_retired_pair_held_without_its_record_is_a_typed_error_and_nothing_is_sent() {
    let device = Device::published();
    // A set rotated with no record of its rotation: what no step writes.
    let held = device
        .profile
        .vault
        .sealed_prekeys(
            &device.profile.database,
            device.profile.signer().registration_id(),
            device.profile.device_id().to_crypto(),
        )
        .unwrap()
        .unwrap();
    let mut rotated = held_of(&device.profile).unwrap();
    let identity = crate::test_support::seed::from_provisioning(super::seed_bytes())
        .unwrap()
        .identity()
        .unwrap();
    rotated
        .rotate_static_prekeys(&identity, &device.clock)
        .unwrap();
    device
        .profile
        .vault
        .replace_prekeys(
            &device.profile.database,
            device.profile.signer().registration_id(),
            device.profile.device_id().to_crypto(),
            &held.sealed,
            &rotated,
        )
        .unwrap();
    device.at(ROTATED);
    let before = device.snapshot();

    let (result, node) = device.step(BundleNode::confirming()).await;

    assert!(
        matches!(result, Err(RotationError::RetiredPairWithoutRecord)),
        "{result:?}"
    );
    assert!(node.saw_nothing());
    assert_eq!(device.snapshot(), before);

    // The twin: a pair retired by the step keeps its record and is sent.
    let twin = Device::published();
    twin.at(ROTATED);
    let _ = twin.step(BundleNode::confirming()).await;
    twin.at(ROTATED + 1);
    let (_, node) = twin
        .step(BundleNode::answering(super::Answer::TimedOut))
        .await;
    assert_eq!(node.only_bundle(), &twin.kept_bundle());
}

/// The entry `Profile::keep_prekeys` of the device at `ROTATED`, and the node it
/// asked: the static step is due (a rotation), and the refill sends its batch.
async fn keep_prekeys_of(
    device: &Device,
) -> (crate::profile::pending_publication::Attempt, BundleNode) {
    let mut directory = DirectoryClient::new(BundleNode::confirming());
    let attempt = device
        .profile
        .keep_prekeys(&mut directory, &crate::test_network::network(super::PUBLIC))
        .await;
    (attempt, directory.into_node())
}

/// The order of the entry (static step, then refill) and the rule that a failed
/// static step never stops the refill, as a twin: a device whose rotation is due
/// sends its bundle before its batch; the same device with a damaged record
/// sends no bundle and still sends its batch. Mutants it kills: the static call
/// deleted (the first scene has no bundle), the static call after the refill
/// (the first scene's order), an early return on the static error (the second
/// scene has no batch).
#[tokio::test]
async fn a_failed_static_step_of_the_entry_does_not_stop_its_refill() {
    let healthy = Device::published();
    let old = healthy.current();
    healthy.at(ROTATED);

    let (attempt, node) = keep_prekeys_of(&healthy).await;

    assert_eq!(
        node.requests,
        [BUNDLE, OTHER],
        "the static step, then the refill"
    );
    assert_rotated(&healthy, old, 2, ROTATED, &node);
    assert!(attempt.reached, "the refill reached the node");

    let damaged = Device::published();
    damaged.at(ROTATED);
    let _ = damaged.step(BundleNode::confirming()).await;
    let mut record = damaged.record().unwrap();
    record[0] = 2;
    damaged.profile.database.put(RECORD_NAME, &record).unwrap();

    let (attempt, node) = keep_prekeys_of(&damaged).await;

    assert_eq!(
        node.requests,
        [OTHER],
        "the static step refused, the refill still ran"
    );
    assert!(attempt.reached, "and the attempt says so");
}
