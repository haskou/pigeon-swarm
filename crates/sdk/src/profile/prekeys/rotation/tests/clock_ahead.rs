// SPDX-License-Identifier: AGPL-3.0-only
//! The times that are later than the clock, one at a time: each of the four starts the mark on its
//! own, to its second, and the static step takes a rotation time as past the silent bound only
//! while it is later than the clock. The looks over 60 days of opens are in the tests of the
//! receiver (`messenger/receiver/tests/prekey_wipe/ahead.rs`).

use super::{
    Answer, BundleNode, CREATED, Device, RECORD_NAME, ROTATED,
    planted::{
        clock_ahead_mark, plant_clock_ahead_mark, plant_retired_keys, plant_unstamped_pair,
        retired_key_stamps,
    },
};

/// The stored mark of the Unix second `at`.
fn mark_of(at: u64) -> Vec<u8> {
    let mut record = vec![1];
    record.extend_from_slice(&(at * 1000).to_be_bytes());
    record
}

/// A mark that is as old as a mark can be.
fn plant_old_mark(device: &Device) {
    plant_clock_ahead_mark(&device.profile, &mark_of(0));
}

/// Asserts that a look one second before `at` starts the mark and that a look at `at` ends it: the
/// time `name` of `device` is `at`, and every other one is earlier.
fn assert_marks_until(device: &Device, at: u64, name: &str) {
    let look = |at: u64| {
        device.at(at);
        device.profile.settle_times_ahead(at * 1000).unwrap();
        clock_ahead_mark(&device.profile)
    };
    assert_eq!(look(at - 1), Some(mark_of(at - 1)), "{name}");
    assert_eq!(look(at), None, "{name}: it is not later than now");
}

#[test]
fn the_creation_time_of_the_current_pair_alone_starts_the_mark() {
    assert_marks_until(&Device::published(), CREATED, "the creation time");
}

#[test]
fn the_stamp_of_the_retired_pair_alone_starts_the_mark() {
    let device = Device::published();
    device.at(ROTATED);
    plant_unstamped_pair(&device.profile);
    device.at(ROTATED + 10);
    device.profile.stamp_retired_pair().unwrap();

    assert_marks_until(&device, ROTATED + 10, "the stamp of the pair");
}

#[test]
fn the_stamp_of_a_one_time_key_alone_starts_the_mark_and_one_that_waits_does_not() {
    let device = Device::published();
    plant_retired_keys(&device.profile, &[7], CREATED + 10);
    assert_marks_until(&device, CREATED + 10, "the stamp of the one-time key");

    plant_retired_keys(&device.profile, &[7], 0);
    let now = CREATED * 1000;
    device.at(CREATED);
    device.profile.settle_times_ahead(now).unwrap();
    assert_eq!(clock_ahead_mark(&device.profile), None, "stamp 0");
}

/// `device` after a rotation at [`ROTATED`] that no node confirmed.
async fn rotated() -> Device {
    let device = Device::published();
    device.at(ROTATED);
    let (step, _) = device.step(BundleNode::answering(Answer::TimedOut)).await;
    step.unwrap();
    assert!(device.retired().is_some(), "it rotated");
    device
}

#[tokio::test]
async fn the_rotation_time_of_a_pair_with_no_stamp_alone_starts_the_mark() {
    let device = rotated().await;
    let mut record = device.record().unwrap();
    record[1..9].copy_from_slice(&(ROTATED + 10).to_be_bytes());
    device.profile.database.put(RECORD_NAME, &record).unwrap();
    assert_marks_until(&device, ROTATED + 10, "the rotation time");

    // Once the pair has a stamp, only the stamp counts.
    device.at(ROTATED);
    device.profile.stamp_retired_pair().unwrap();
    device.profile.settle_times_ahead(ROTATED * 1000).unwrap();
    assert_eq!(clock_ahead_mark(&device.profile), None);
}

#[tokio::test]
async fn an_old_mark_ends_the_silent_bound_only_of_a_rotation_time_later_than_the_clock() {
    let device = rotated().await;
    plant_old_mark(&device);

    for (at, is_stamped) in [(ROTATED, false), (ROTATED - 1, true)] {
        device.at(at);
        let (step, node) = device.step(BundleNode::answering(Answer::TimedOut)).await;
        step.unwrap();
        assert_eq!(node.bundles.len(), 1, "{at}: the kept bundle");
        // Only a pair with no stamp takes one.
        let takes_a_stamp = device.held().stamp_retired(&device.clock).unwrap();
        assert_eq!(!takes_a_stamp, is_stamped, "{at}");
    }
}

#[test]
fn a_sealed_set_that_cannot_be_read_does_not_stop_the_stamps_of_the_one_time_keys() {
    let device = Device::published();
    plant_retired_keys(&device.profile, &[7], CREATED + 10);
    plant_old_mark(&device);
    let sealed = "prekeys.private.v1";
    device.profile.database.put(sealed, &[1]).unwrap();

    device.profile.settle_times_ahead(CREATED * 1000).unwrap();

    assert_eq!(retired_key_stamps(&device.profile), [(7, CREATED)]);
}
