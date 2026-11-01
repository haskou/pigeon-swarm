// SPDX-License-Identifier: AGPL-3.0-only
//! The per-(source prefix, queue) sub-cap of the intro ledger (ADR 0021
//! section 2.7; user decision 2026-10-30): one prefix cannot fill a queue.

use super::{
    ledger::{QueueKind, Refusal},
    ledger_tests::{KIB, MIB, id, ledger, ledger_with_divisor, prefix, queue},
};

#[test]
fn one_prefix_cannot_fill_a_queue() {
    let mut ledger = ledger(100);
    // The sub-cap is 1/4 of the 1 MiB cap of the queue: one blob of 256 KiB.
    assert_eq!(
        ledger.admit(&queue(1), QueueKind::Stranger, prefix(1), 256 * KIB),
        Ok(())
    );
    ledger.record(id(1), &queue(1), QueueKind::Stranger, prefix(1), 256 * KIB);
    assert_eq!(
        ledger.admit(&queue(1), QueueKind::Stranger, prefix(1), 16 * KIB),
        Err(Refusal::PrefixQueueFull)
    );
    // The queue still has 768 KiB for other prefixes, so it takes four of them
    // in all, and the fifth finds it full.
    for writer in 2..=4_u32 {
        ledger
            .admit(&queue(1), QueueKind::Stranger, prefix(writer), 256 * KIB)
            .unwrap();
        ledger.record(
            id(i64::from(writer)),
            &queue(1),
            QueueKind::Stranger,
            prefix(writer),
            256 * KIB,
        );
    }
    assert_eq!(
        ledger.admit(&queue(1), QueueKind::Stranger, prefix(5), 16 * KIB),
        Err(Refusal::QueueFull)
    );
}

#[test]
fn the_sub_cap_is_per_queue_so_a_prefix_may_write_to_another_queue() {
    let mut ledger = ledger(100);
    ledger.record(id(1), &queue(1), QueueKind::Stranger, prefix(1), 256 * KIB);
    assert_eq!(
        ledger.admit(&queue(2), QueueKind::Stranger, prefix(1), 256 * KIB),
        Ok(())
    );
}

#[test]
fn a_sub_cap_of_one_byte_over_is_refused() {
    let mut ledger = ledger(100);
    ledger.record(id(1), &queue(1), QueueKind::Stranger, prefix(1), 240 * KIB);
    assert_eq!(
        ledger.admit(&queue(1), QueueKind::Stranger, prefix(1), 16 * KIB),
        Ok(())
    );
    assert_eq!(
        ledger.admit(&queue(1), QueueKind::Stranger, prefix(1), 16 * KIB + 1),
        Err(Refusal::PrefixQueueFull)
    );
}

#[test]
fn a_prefix_over_its_blob_sub_cap_is_refused_although_the_bytes_fit() {
    // 8 blobs per queue and divisor 4: two blobs per prefix and queue.
    let mut ledger = ledger(8);
    for blob in 1..=2 {
        ledger.record(
            id(blob),
            &queue(1),
            QueueKind::Stranger,
            prefix(1),
            16 * KIB,
        );
    }
    assert_eq!(
        ledger.admit(&queue(1), QueueKind::Stranger, prefix(1), 16 * KIB),
        Err(Refusal::PrefixQueueFull)
    );
    assert_eq!(
        ledger.admit(&queue(1), QueueKind::Stranger, prefix(2), 16 * KIB),
        Ok(())
    );
}

#[test]
fn with_a_blob_cap_equal_to_the_divisor_a_prefix_holds_one_blob_per_queue() {
    let mut ledger = ledger(4);
    ledger.record(id(1), &queue(1), QueueKind::Stranger, prefix(1), 16 * KIB);
    assert_eq!(
        ledger.admit(&queue(1), QueueKind::Stranger, prefix(1), 16 * KIB),
        Err(Refusal::PrefixQueueFull)
    );
}

#[test]
fn a_release_gives_the_sub_cap_back() {
    let mut ledger = ledger(100);
    ledger.record(id(1), &queue(1), QueueKind::Stranger, prefix(1), 256 * KIB);
    assert_eq!(ledger.prefix_queue_bytes(prefix(1), &queue(1)), 256 * KIB);
    ledger.release(id(1), &queue(1), QueueKind::Stranger, 256 * KIB);
    assert_eq!(ledger.prefix_queue_bytes(prefix(1), &queue(1)), 0);
    assert_eq!(
        ledger.admit(&queue(1), QueueKind::Stranger, prefix(1), 256 * KIB),
        Ok(())
    );
}

#[test]
fn releasing_one_of_two_blobs_returns_exactly_its_bytes_to_the_sub_cap() {
    // The entry of the (prefix, queue) pair survives the release (one blob
    // stays), so the bytes must be given back by the release itself.
    let mut ledger = ledger(100);
    ledger.record(id(1), &queue(1), QueueKind::Stranger, prefix(1), 128 * KIB);
    ledger.record(id(2), &queue(1), QueueKind::Stranger, prefix(1), 128 * KIB);
    assert_eq!(
        ledger.admit(&queue(1), QueueKind::Stranger, prefix(1), 16 * KIB),
        Err(Refusal::PrefixQueueFull)
    );
    ledger.release(id(1), &queue(1), QueueKind::Stranger, 128 * KIB);
    assert_eq!(ledger.prefix_queue_bytes(prefix(1), &queue(1)), 128 * KIB);
    assert_eq!(
        ledger.admit(&queue(1), QueueKind::Stranger, prefix(1), 128 * KIB),
        Ok(())
    );
    assert_eq!(
        ledger.admit(&queue(1), QueueKind::Stranger, prefix(1), 128 * KIB + 1),
        Err(Refusal::PrefixQueueFull)
    );
}

#[test]
fn a_release_of_one_blob_frees_only_its_own_prefix_and_queue() {
    let mut ledger = ledger(100);
    ledger.record(id(1), &queue(1), QueueKind::Stranger, prefix(1), 128 * KIB);
    ledger.record(id(2), &queue(2), QueueKind::Stranger, prefix(1), 128 * KIB);
    ledger.record(id(3), &queue(1), QueueKind::Stranger, prefix(2), 128 * KIB);
    ledger.release(id(1), &queue(1), QueueKind::Stranger, 128 * KIB);
    assert_eq!(ledger.prefix_queue_bytes(prefix(1), &queue(1)), 0);
    assert_eq!(ledger.prefix_queue_bytes(prefix(1), &queue(2)), 128 * KIB);
    assert_eq!(ledger.prefix_queue_bytes(prefix(2), &queue(1)), 128 * KIB);
}

#[test]
fn the_sub_cap_counts_a_linking_queue_too() {
    let mut ledger = ledger(100);
    ledger.record(id(1), &queue(1), QueueKind::Linking, prefix(1), 256 * KIB);
    assert_eq!(
        ledger.admit(&queue(1), QueueKind::Linking, prefix(1), 16 * KIB),
        Err(Refusal::PrefixQueueFull)
    );
}

#[test]
fn a_larger_sub_cap_follows_the_divisor() {
    // Divisor 2: half of the 1 MiB queue cap.
    let mut ledger = ledger_with_divisor(100, 2);
    ledger.record(id(1), &queue(1), QueueKind::Stranger, prefix(1), 256 * KIB);
    assert_eq!(
        ledger.admit(&queue(1), QueueKind::Stranger, prefix(1), 256 * KIB),
        Ok(())
    );
    ledger.record(id(2), &queue(1), QueueKind::Stranger, prefix(1), 256 * KIB);
    assert_eq!(
        ledger.admit(&queue(1), QueueKind::Stranger, prefix(1), 16 * KIB),
        Err(Refusal::PrefixQueueFull)
    );
    assert_eq!(ledger.prefix_queue_bytes(prefix(1), &queue(1)), MIB / 2);
}
