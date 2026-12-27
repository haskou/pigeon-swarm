// SPDX-License-Identifier: AGPL-3.0-only
//! The recovery of a malformed batch sequence record (ADR 0014 section 2.6.2,
//! "Recovery of a malformed record"): the next number is above the signed
//! counter of all nodes, a `STALE` floor moves it only inside its window, and a
//! device that cannot read its counter signs nothing. Real profiles and real
//! signed batches; the double replaces the node.

use pigeon_core::registration::resign::SignedFloor;
use pigeon_proto::directory::PrekeyBatch;
use pigeon_store::batch_sequence;

use super::super::sequence::{self, Start};
use super::{
    Answer, Device, PEER, PoolNode, RefillError, START, public, refill,
    reoffer::{OTHER_NODE, remove_this_device, with_forty_listed},
    set_between_read_and_record, sorted, spend,
};
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    profile::{
        NodeFaultCause, Profile, ProfileError, StoredRecord,
        pending_publication::{
            signed_floor::{SIGNED_FLOOR_RECORD_NAME, StoredFloor},
            tests::held_now,
        },
    },
};

/// A record of another format byte, which the store never writes.
const MALFORMED: &[u8] = &[2, 0, 0, 0, 0, 0, 0, 0, 1];

fn record_name_of(node_peer_id: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut name = String::from("batch.sequence.v1.");
    for byte in node_peer_id {
        write!(name, "{byte:02x}").unwrap();
    }
    name
}

/// The stored bytes of the record of `node_peer_id`, `None` when there is none.
fn record_of(profile: &Profile, node_peer_id: &[u8]) -> Option<Vec<u8>> {
    profile
        .database
        .get(&record_name_of(node_peer_id))
        .unwrap()
        .map(|record| record.to_vec())
}

fn damage(device: &Device) {
    device
        .profile
        .database
        .put(&record_name_of(PEER), MALFORMED)
        .unwrap();
}

/// A device whose first refill at [`PEER`] was sent at 2 (the counter is 2 too)
/// and the batch it sent.
async fn refilled_at_two() -> (Device, PrekeyBatch) {
    let device = Device::published(10);
    let (outcome, mut node) = refill(&device.profile, PoolNode::holding(10)).await;
    outcome.unwrap();
    let batch = node.batches.remove(0);
    assert_eq!(batch.sequence, 2);
    assert_eq!(device.signed_floor().batch_sequence, 2);
    (device, batch)
}

/// A device whose record of [`PEER`] is malformed and whose counter is 2.
async fn damaged_at_two() -> Device {
    let (device, _) = refilled_at_two().await;
    damage(&device);
    device
}

/// Writes a counter of `batch_sequence`, as a batch signed elsewhere would.
fn write_counter(profile: &Profile, batch_sequence: u64) {
    let counter = SignedFloor {
        bundle_version: 1,
        batch_sequence,
    };
    profile
        .database
        .put(SIGNED_FLOOR_RECORD_NAME, &counter.encode())
        .unwrap();
}

/// Deletes the counter, which no path of the product does.
fn lose_counter(profile: &Profile) {
    profile.database.delete(SIGNED_FLOOR_RECORD_NAME).unwrap();
}

/// Refills [`PEER`] and asserts that nothing left and that the record, the
/// counter and the sealed keys are the bytes they were; returns the error.
async fn refused_and_unchanged(device: &Device) -> RefillError {
    let record = record_of(&device.profile, PEER);
    let sealed = held_now(&device.profile).sealed;
    let counter = device.profile.stored_signed_floor_record().unwrap();

    let (outcome, node) = refill(&device.profile, PoolNode::holding(100)).await;

    assert_eq!(node.batches.len(), 0, "no request left");
    assert_eq!(record_of(&device.profile, PEER), record);
    assert_eq!(*held_now(&device.profile).sealed, *sealed);
    assert_eq!(
        device.profile.stored_signed_floor_record().unwrap(),
        counter
    );
    outcome.unwrap_err()
}

// ---- the number -------------------------------------------------------------

#[tokio::test]
async fn a_malformed_record_is_recovered_one_above_the_counter_of_all_nodes() {
    let (device, first) = refilled_at_two().await;
    spend(&device.profile, &device.first_batch[..5]);
    let (_, other) = refill(&device.profile, PoolNode::at(OTHER_NODE, 0)).await;
    assert_eq!(other.batches[0].sequence, 3);
    damage(&device);

    let (outcome, node) = refill(&device.profile, PoolNode::holding(100)).await;

    outcome.unwrap();
    assert_eq!(first.sequence, 2);
    assert_eq!(node.batches.len(), 1);
    assert_eq!(node.batches[0].sequence, 4);
    assert_eq!(device.highest_sent(PEER), Some(4));
    assert_eq!(device.signed_floor().batch_sequence, 4);
    assert_eq!(device.highest_sent(OTHER_NODE), Some(3), "not touched");
}

#[tokio::test]
async fn a_reserved_number_that_was_never_signed_may_come_back_and_no_signed_one_does() {
    let (device, first) = refilled_at_two().await;
    batch_sequence::record_sent(&device.profile.database, PEER, 9).unwrap();
    damage(&device);
    let mut sent = vec![first.sequence];

    for _ in 0..8 {
        let (outcome, node) = refill(&device.profile, PoolNode::holding(100)).await;
        outcome.unwrap();
        sent.extend(node.batches.iter().map(|batch| batch.sequence));
    }

    assert_eq!(
        sent,
        [2, 3, 4, 5, 6, 7, 8, 9, 10],
        "9 was reserved and never signed; every number sent differs"
    );
}

// ---- both records -----------------------------------------------------------

#[tokio::test]
async fn no_state_of_the_record_lets_a_refill_go_on_without_a_valid_counter() {
    type Plant = fn(&Device);
    let records: [(&str, Plant); 3] = [
        ("valid", |device| {
            batch_sequence::record_sent(&device.profile.database, PEER, 7).unwrap();
        }),
        ("malformed", damage),
        ("missing", |_| {}),
    ];
    for (record, plant) in records {
        let device = Device::published(10);
        plant(&device);
        lose_counter(&device.profile);

        let error = refused_and_unchanged(&device).await;

        assert!(
            matches!(error, RefillError::Profile(ProfileError::RecordMissing)),
            "{record} record, no counter: {error:?}"
        );

        device
            .profile
            .database
            .put(SIGNED_FLOOR_RECORD_NAME, b"not a counter")
            .unwrap();

        let error = refused_and_unchanged(&device).await;

        assert!(
            matches!(
                error,
                RefillError::Profile(ProfileError::StoredRecordMalformed(
                    StoredRecord::SignedFloor
                ))
            ),
            "{record} record, malformed counter: {error:?}"
        );
    }
}

#[tokio::test]
async fn a_counter_with_no_successor_recovers_nothing() {
    for counter in [u64::MAX - 1, u64::MAX] {
        let device = damaged_at_two().await;
        write_counter(&device.profile, counter);

        let error = refused_and_unchanged(&device).await;

        assert!(
            matches!(error, RefillError::NoBatchSequence),
            "{counter}: {error:?}"
        );
    }
}

#[tokio::test]
async fn a_stop_after_the_recovered_number_is_recorded_takes_the_next_one() {
    let device = damaged_at_two().await;
    let reserved = sequence::reserve(&device.profile, PEER, Start::Next).unwrap();
    assert_eq!(reserved.sequence, 3);
    assert_eq!(device.highest_sent(PEER), Some(3));
    assert_eq!(device.signed_floor().batch_sequence, 2, "not signed yet");
    let device = device.reopened_at(START);

    let (outcome, node) = refill(&device.profile, PoolNode::holding(100)).await;

    outcome.unwrap();
    assert_eq!(node.batches.len(), 1);
    assert_eq!(node.batches[0].sequence, 4, "3 is skipped, not used");
    assert_eq!(device.highest_sent(PEER), Some(4));
    assert_eq!(device.signed_floor().batch_sequence, 4);
}

// ---- STALE ------------------------------------------------------------------

#[tokio::test]
async fn a_stale_answer_cannot_lower_or_exhaust_a_recovered_sequence() {
    // The counter is 2, so the recovered number is 3.
    let recovered = 3;
    for (current, next) in [(0, recovered + 1), (recovered + 1024, recovered + 1025)] {
        let device = damaged_at_two().await;

        let node = PoolNode::scripted(100, &[Answer::Stale(current)]);
        let (outcome, node) = refill(&device.profile, node).await;

        outcome.unwrap();
        let sent: Vec<u64> = node.batches.iter().map(|batch| batch.sequence).collect();
        assert_eq!(sent, [recovered, next], "floor {current}");
        assert_eq!(device.highest_sent(PEER), Some(next));
    }
    for current in [recovered + 1025, u64::MAX - 1] {
        let device = damaged_at_two().await;

        let node = PoolNode::scripted(100, &[Answer::Stale(current)]);
        let (outcome, node) = refill(&device.profile, node).await;

        assert!(
            matches!(
                outcome,
                Err(RefillError::NodeFault(NodeFaultCause::BeyondWindow))
            ),
            "floor {current}: {outcome:?}"
        );
        assert_eq!(node.batches.len(), 1, "floor {current}");
        assert_eq!(node.batches[0].sequence, recovered);
        assert_eq!(device.highest_sent(PEER), Some(recovered));
    }
}

/// A device with a batch at 2 that is kept because no answer came, and that
/// batch.
async fn kept_unanswered() -> (Device, PrekeyBatch) {
    let device = Device::published(60);
    let (outcome, mut node) =
        refill(&device.profile, PoolNode::answering(60, Answer::TimedOut)).await;
    assert!(outcome.is_err());
    (device, node.batches.remove(0))
}

/// As [`kept_unanswered`], with a malformed record: `STALE` to the kept batch
/// reaches the recovery itself.
async fn kept_and_damaged() -> (Device, PrekeyBatch) {
    let (device, kept) = kept_unanswered().await;
    damage(&device);
    (device, kept)
}

#[tokio::test]
async fn a_stale_answer_to_the_kept_batch_recovers_above_the_counter_and_in_its_window_only() {
    // The counter is 2, so the window ends at 2 + 1 024.
    for (current, next) in [(0, 3), (2 + 1024, 2 + 1025)] {
        let (device, kept) = kept_and_damaged().await;

        let node = PoolNode::scripted(100, &[Answer::Stale(current)]);
        let (outcome, node) = refill(&device.profile, node).await;

        outcome.unwrap();
        assert_eq!(node.batches.len(), 2, "floor {current}");
        assert_eq!(node.batches[0], kept, "floor {current}");
        assert_eq!(node.batches[1].sequence, next, "floor {current}");
        assert_eq!(device.highest_sent(PEER), Some(next));
    }
    for current in [2 + 1025, u64::MAX - 1] {
        let (device, _) = kept_and_damaged().await;

        let node = PoolNode::scripted(100, &[Answer::Stale(current)]);
        let (outcome, node) = refill(&device.profile, node).await;

        assert!(
            matches!(
                outcome,
                Err(RefillError::NodeFault(NodeFaultCause::BeyondWindow))
            ),
            "floor {current}: {outcome:?}"
        );
        assert_eq!(node.batches.len(), 1, "only the kept bytes, {current}");
        assert_eq!(record_of(&device.profile, PEER).as_deref(), Some(MALFORMED));
        assert_eq!(device.signed_floor().batch_sequence, 2);
    }
}

#[tokio::test]
async fn a_batch_kept_unconfirmed_is_sent_again_as_the_same_bytes_before_the_recovery() {
    let (device, kept) = kept_and_damaged().await;

    let (outcome, node) = refill(&device.profile, PoolNode::holding(60)).await;

    outcome.unwrap();
    assert_eq!(node.batches.len(), 2);
    assert_eq!(node.batches[0], kept, "the same bytes, first");
    assert_eq!(node.batches[1].sequence, 3);
    assert_eq!(device.highest_sent(PEER), Some(3));
}

#[tokio::test]
async fn a_stale_answer_to_a_kept_batch_without_a_counter_signs_nothing() {
    let (device, kept) = kept_unanswered().await;
    lose_counter(&device.profile);
    let record = record_of(&device.profile, PEER);
    let held = device.held();

    let node = PoolNode::scripted(60, &[Answer::Stale(5)]);
    let (outcome, node) = refill(&device.profile, node).await;

    assert!(
        matches!(
            outcome,
            Err(RefillError::Profile(ProfileError::RecordMissing))
        ),
        "{outcome:?}"
    );
    assert_eq!(node.batches, [kept], "only the kept bytes left");
    assert_eq!(record_of(&device.profile, PEER), record);
    assert_eq!(device.held(), held);
    assert_eq!(device.profile.stored_signed_floor_record().unwrap(), None);
}

// ---- another handle ---------------------------------------------------------

#[tokio::test]
async fn a_rival_that_recovers_first_makes_a_re_read_and_a_new_number() {
    let device = damaged_at_two().await;
    let other = device.restarted();
    let mut rival_pending = true;
    let _hook = set_between_read_and_record(move || {
        if std::mem::take(&mut rival_pending) {
            let malformed = batch_sequence::malformed_record(&other.database, PEER)
                .unwrap()
                .unwrap();
            batch_sequence::replace_malformed(&other.database, &malformed, 3).unwrap();
        }
    });

    let (outcome, node) = refill(&device.profile, PoolNode::holding(100)).await;

    outcome.unwrap();
    assert_eq!(node.batches.len(), 1);
    assert_eq!(
        node.batches[0].sequence, 4,
        "the number the rival took is not used"
    );
    assert_eq!(device.highest_sent(PEER), Some(4));
}

#[tokio::test]
async fn a_rival_that_signs_in_the_gap_stops_the_batch() {
    let device = damaged_at_two().await;
    let held = device.held();
    let other = device.restarted();
    let _hook = set_between_read_and_record(move || {
        let read = StoredFloor::read(&other).unwrap();
        let signed = SignedFloor {
            bundle_version: read.floor.bundle_version,
            batch_sequence: 3,
        };
        other
            .database
            .transaction(|transaction| read.raise_in(transaction, signed))
            .unwrap();
    });

    let (outcome, node) = refill(&device.profile, PoolNode::holding(100)).await;

    assert!(
        matches!(
            outcome,
            Err(RefillError::Profile(ProfileError::PublicationChanged))
        ),
        "{outcome:?}"
    );
    assert_eq!(node.batches.len(), 0, "no request left");
    assert_eq!(device.held(), held);
    assert_eq!(device.signed_floor().batch_sequence, 3, "the rival's");
}

// ---- the keys held back and a removed device ----------------------------------

#[tokio::test]
async fn the_keys_held_back_for_the_node_are_retired_and_not_offered() {
    let (device, listed) = with_forty_listed().await;
    damage(&device);
    let device = device.reopened_at(START + 9);

    let (outcome, node) = refill(&device.profile, PoolNode::holding(60)).await;

    assert_eq!(outcome.unwrap().keys, 0, "no listed key, and no room");
    assert_eq!(node.batches.len(), 1);
    assert_eq!(node.batches[0].sequence, 3);
    assert_eq!(node.batches[0].one_time_prekeys.len(), 0);
    assert_eq!(device.retired_at(START + 9), sorted(listed));
    assert_eq!(device.listed(), None);
}

#[tokio::test]
async fn a_removed_device_recovers_nothing() {
    let (device, listed) = with_forty_listed().await;
    damage(&device);
    remove_this_device(&device);
    let counter = device.signed_floor();

    let mut directory = DirectoryClient::new(PoolNode::holding(60));
    let attempt = device
        .profile
        .refill_for_tests(&public(), &mut directory)
        .await;

    assert!(!attempt.reached);
    assert!(
        matches!(
            attempt.result,
            Err(RefillError::Sdk(SdkError::OwnDeviceRemoved))
        ),
        "{:?}",
        attempt.result
    );
    assert_eq!(directory.into_node().batches.len(), 0, "no request left");
    assert_eq!(record_of(&device.profile, PEER).as_deref(), Some(MALFORMED));
    assert_eq!(device.signed_floor(), counter);
    assert_eq!(device.listed(), Some((2, listed)));
}
