// SPDX-License-Identifier: AGPL-3.0-only
//! The accounting of the intro queues (ADR 0021 section 2.7): the caps, their
//! order, the slices and the release of a share.

use pigeon_proto::mailbox_v1::IntroQueueKey;

use super::{
    ledger::{Ledger, QueueKind, Refusal},
    limits::{IntroLimits, IntroSettings},
    store::IntroBlobId,
};
use crate::connection_gate::SourcePrefix;

pub(super) const KIB: u64 = 1024;
pub(super) const MIB: u64 = 1024 * KIB;

/// Budget 64 MiB, reserve 4 MiB: caps of 1 MiB, a sub-cap of 256 KiB (divisor
/// 4), strangers' slice of 60 MiB.
pub(super) fn ledger(max_blobs_per_queue: u32) -> Ledger {
    ledger_with_divisor(max_blobs_per_queue, 4)
}

/// As [`ledger`], with the divisor of the per-(prefix, queue) sub-cap given.
pub(super) fn ledger_with_divisor(max_blobs_per_queue: u32, prefix_queue_divisor: u32) -> Ledger {
    Ledger::new(
        IntroLimits::new(IntroSettings {
            budget_bytes: 64 * MIB,
            linking_reserve_bytes: 4 * MIB,
            max_blobs_per_queue,
            prefix_queue_divisor,
            expiry_days: 30,
            requester_per_hour: 10,
            requester_burst: 5,
            target_per_hour: 200,
            prefix_per_hour: 100,
            prefix_burst: 20,
        })
        .unwrap(),
    )
}

pub(super) fn queue(n: u8) -> IntroQueueKey {
    IntroQueueKey::new([n; 32])
}

pub(super) const fn prefix(n: u32) -> SourcePrefix {
    SourcePrefix::V4(n)
}

pub(super) const fn id(n: i64) -> IntroBlobId {
    IntroBlobId::new(n)
}

#[test]
fn a_queue_over_its_byte_cap_is_refused() {
    let mut ledger = ledger(100);
    ledger.record(id(1), &queue(1), QueueKind::Stranger, prefix(1), 768 * KIB);
    assert_eq!(
        ledger.admit(&queue(1), QueueKind::Stranger, prefix(2), 256 * KIB + 1),
        Err(Refusal::QueueFull)
    );
    assert_eq!(
        ledger.admit(&queue(1), QueueKind::Stranger, prefix(2), 256 * KIB),
        Ok(())
    );
}

#[test]
fn a_queue_over_its_blob_count_is_refused() {
    // 4 blobs is the least the divisor 4 allows; one prefix each, so that the
    // sub-cap is not what refuses.
    let mut ledger = ledger(4);
    for n in 1..=4 {
        ledger.record(
            id(i64::from(n)),
            &queue(1),
            QueueKind::Stranger,
            prefix(n),
            16 * KIB,
        );
    }
    assert_eq!(
        ledger.admit(&queue(1), QueueKind::Stranger, prefix(5), 16 * KIB),
        Err(Refusal::QueueFull)
    );
}

#[test]
fn a_prefix_over_its_share_through_many_queues_is_refused() {
    let mut ledger = ledger(100);
    // 1 MiB share: four 256 KiB blobs into four different queues.
    for n in 0..4 {
        ledger
            .admit(&queue(n), QueueKind::Stranger, prefix(1), 256 * KIB)
            .unwrap();
        ledger.record(
            id(i64::from(n)),
            &queue(n),
            QueueKind::Stranger,
            prefix(1),
            256 * KIB,
        );
    }
    assert_eq!(
        ledger.admit(&queue(9), QueueKind::Stranger, prefix(1), 16 * KIB),
        Err(Refusal::PrefixShareFull)
    );
    // Another prefix is not affected.
    assert_eq!(
        ledger.admit(&queue(9), QueueKind::Stranger, prefix(2), 16 * KIB),
        Ok(())
    );
}

#[test]
fn the_share_counts_across_the_linking_reserve_and_the_stranger_slice() {
    let mut ledger = ledger(100);
    ledger.record(id(1), &queue(1), QueueKind::Stranger, prefix(1), 512 * KIB);
    ledger.record(id(2), &queue(2), QueueKind::Linking, prefix(1), 512 * KIB);
    assert_eq!(ledger.prefix_bytes(prefix(1)), MIB);
    assert_eq!(
        ledger.admit(&queue(3), QueueKind::Stranger, prefix(1), 16 * KIB),
        Err(Refusal::PrefixShareFull)
    );
    assert_eq!(
        ledger.admit(&queue(4), QueueKind::Linking, prefix(1), 16 * KIB),
        Err(Refusal::PrefixShareFull)
    );
}

#[test]
fn a_release_returns_the_share_and_a_write_is_admitted_again() {
    let mut ledger = ledger(100);
    ledger.record(id(1), &queue(1), QueueKind::Stranger, prefix(1), MIB);
    assert!(
        ledger
            .admit(&queue(2), QueueKind::Stranger, prefix(1), 16 * KIB)
            .is_err()
    );
    ledger.release(id(1), &queue(1), QueueKind::Stranger, MIB);
    assert_eq!(ledger.prefix_bytes(prefix(1)), 0);
    assert_eq!(ledger.slice_bytes(QueueKind::Stranger), 0);
    assert_eq!(
        ledger.admit(&queue(2), QueueKind::Stranger, prefix(1), 16 * KIB),
        Ok(())
    );
}

#[test]
fn the_reserve_is_refused_to_strangers_queues_and_the_rest_to_linking_queues() {
    let mut ledger = ledger(1000);
    // Fill the 60 MiB stranger slice with 60 prefixes of 1 MiB each.
    for n in 0..60_u32 {
        let queue_key = queue(u8::try_from(n % 50).unwrap());
        ledger.record(
            id(i64::from(n)),
            &queue_key,
            QueueKind::Stranger,
            prefix(n),
            MIB,
        );
    }
    // A stranger's queue is full although the reserve is empty.
    assert_eq!(
        ledger.admit(&queue(200), QueueKind::Stranger, prefix(100), 16 * KIB),
        Err(Refusal::BudgetFull)
    );
    // The reserve admits a linking queue, of a prefix that holds nothing yet.
    assert_eq!(
        ledger.admit(&queue(201), QueueKind::Linking, prefix(100), 256 * KIB),
        Ok(())
    );
    // Fill the 4 MiB reserve with four prefixes of 1 MiB.
    for n in 100..104_u32 {
        ledger.record(
            id(i64::from(n)),
            &queue(210),
            QueueKind::Linking,
            prefix(n),
            MIB,
        );
    }
    assert_eq!(
        ledger.admit(&queue(202), QueueKind::Linking, prefix(105), 16 * KIB),
        Err(Refusal::BudgetFull)
    );
    // The stranger slice is untouched by the reserve: still exactly full.
    assert_eq!(ledger.slice_bytes(QueueKind::Stranger), 60 * MIB);
}

#[test]
fn a_restored_blob_counts_for_the_queue_and_the_slice_but_for_no_prefix() {
    let mut ledger = ledger(100);
    ledger.restore(id(7), &queue(1), QueueKind::Stranger, MIB);
    assert_eq!(ledger.slice_bytes(QueueKind::Stranger), MIB);
    assert_eq!(
        ledger.admit(&queue(1), QueueKind::Stranger, prefix(1), 16 * KIB),
        Err(Refusal::QueueFull)
    );
    assert_eq!(ledger.prefix_bytes(prefix(1)), 0);
    // Releasing an unknown writer frees queue, slice and the unknown share.
    ledger.release(id(7), &queue(1), QueueKind::Stranger, MIB);
    assert_eq!(ledger.slice_bytes(QueueKind::Stranger), 0);
    assert_eq!(ledger.unknown_source_bytes(), 0);
}
