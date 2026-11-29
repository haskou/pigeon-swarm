// SPDX-License-Identifier: AGPL-3.0-only
//! A rival write of the record `prekeys.rotation.v1` between the reads and the
//! one transaction of a rotation (spec 3.2.1 row P1): the compare-and-swap of
//! the record is as strong as that of the sealed set and the counter, so a
//! lost one leaves none of the three written and sends nothing.

use super::{
    Answer, BundleNode, DAY, Device, GRACE, ROTATED, assert_rotated, set_between_read_and_write,
};
use crate::profile::pending_publication::rotation::RECORD_NAME;

const RIVAL: &[u8] = b"a record another handle wrote";

#[tokio::test]
async fn a_rival_record_where_none_was_read_leaves_none_of_the_three_written() {
    let device = Device::published();
    let rival = device.rival();
    let armed = set_between_read_and_write(move || {
        rival.database.put(RECORD_NAME, RIVAL).unwrap();
    });
    device.at(ROTATED);
    let old = device.current();

    let (_, node) = device.step(BundleNode::confirming()).await;

    assert!(node.saw_nothing(), "nothing left");
    assert_eq!(device.record(), Some(RIVAL.to_vec()), "the rival's record");
    assert_eq!(device.retired(), None, "no rotated set");
    assert_eq!(device.current(), old);
    assert_eq!(device.signed_version(), 1, "no raised counter");

    drop(armed);
    device.profile.database.delete(RECORD_NAME).unwrap();
    let (_, node) = device.step(BundleNode::confirming()).await;
    assert_rotated(&device, old, 2, ROTATED, &node);
}

#[tokio::test]
async fn a_rival_record_over_the_one_that_was_read_leaves_none_of_the_three_written() {
    let device = Device::published();
    device.at(ROTATED);
    let (_, node) = device.step(BundleNode::answering(Answer::Confirm)).await;
    assert_eq!(node.bundles.len(), 1, "the first rotation");
    let first = device.current();
    let rival = device.rival();
    let armed = set_between_read_and_write(move || {
        rival.database.put(RECORD_NAME, RIVAL).unwrap();
    });
    // The stamp is at ROTATED: the pair is wiped and the due one rotates again.
    device.at(ROTATED + GRACE);

    let (_, node) = device.step(BundleNode::confirming()).await;

    assert!(node.saw_nothing(), "nothing left");
    assert_eq!(device.record(), Some(RIVAL.to_vec()), "the rival's record");
    assert_eq!(device.current(), first, "no second rotation");
    assert_eq!(device.retired(), None, "the wipe is its own transaction");
    assert_eq!(device.signed_version(), 2, "no raised counter");

    drop(armed);
    device.at(ROTATED + GRACE + DAY);
    device.profile.database.delete(RECORD_NAME).unwrap();
    let (_, node) = device.step(BundleNode::confirming()).await;
    assert_rotated(&device, first, 3, ROTATED + GRACE + DAY, &node);
}
