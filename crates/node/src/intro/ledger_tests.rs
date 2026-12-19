// SPDX-License-Identifier: AGPL-3.0-only
//! The accounting of the intro queues (ADR 0021 section 2.7): the caps, their
//! order, the slices and the release of a share.

use pigeon_proto::mailbox_v1::IntroQueueKey;

use super::{
    ledger::{Ledger, QueueKind, Refusal},
    limits::{IntroLimits, IntroSettings},
    store::IntroBlobId,
};
use crate::connection_gate::{Level, SourceKeys, SourcePrefix, native_source};

pub(super) const KIB: u64 = 1024;
pub(super) const MIB: u64 = 1024 * KIB;

/// Budget 64 MiB, reserve 4 MiB: caps of 1 MiB, a sub-cap of 256 KiB (divisor
/// 4), strangers' slice of 60 MiB. A native IPv6 source holds at most 1 MiB at its `/48` and
/// 4 MiB at its `/32` (and 2 MiB of the reserve), 256 KiB and 512 KiB of one queue.
pub(super) fn ledger(max_blobs_per_queue: u32) -> Ledger {
    ledger_with_divisor(max_blobs_per_queue, 4)
}

/// As [`ledger`], with the divisor of the per-(prefix, queue) sub-cap given.
pub(super) fn ledger_with_divisor(max_blobs_per_queue: u32, prefix_queue_divisor: u32) -> Ledger {
    ledger_with_budget(64 * MIB, max_blobs_per_queue, prefix_queue_divisor)
}

/// As [`ledger`], with the budget, the blobs of a queue and the divisor given (the reserve is
/// 4 MiB).
pub(super) fn ledger_with_budget(
    budget_bytes: u64,
    max_blobs_per_queue: u32,
    prefix_queue_divisor: u32,
) -> Ledger {
    Ledger::new(
        IntroLimits::new(IntroSettings {
            budget_bytes,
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

/// The source of an IPv4 writer `n`: one level, the base prefix.
pub(super) const fn prefix(n: u32) -> SourceKeys {
    SourceKeys::single_level(SourcePrefix::V4(n))
}

pub(super) const fn id(n: i64) -> IntroBlobId {
    IntroBlobId::new(n)
}

/// The native IPv6 source in the `/56` number `subnet` of the `/48` number `site` of the
/// `/32` number `allocation`: a `/56` base, a `/48` and a `/32` key.
pub(super) fn native(allocation: u16, site: u16, subnet: u16) -> SourceKeys {
    native_source(0x2001, 0x0db8 + allocation, site, subnet)
}

/// A write of `size` bytes of `source` into `queue`: admitted and recorded, or the refusal.
pub(super) fn write(
    ledger: &mut Ledger,
    next_id: &mut i64,
    queue: &IntroQueueKey,
    kind: QueueKind,
    source: SourceKeys,
    size: u64,
) -> Result<(), Refusal> {
    ledger.admit(queue, kind, source, size)?;
    *next_id += 1;
    ledger.record(id(*next_id), queue, kind, source, size);
    Ok(())
}

/// How many of `answers` are `Ok`, and that every other one is `refusal`.
pub(super) fn admitted_and_refused(
    answers: &[Result<(), Refusal>],
    refusal: Refusal,
) -> (usize, usize) {
    let admitted = answers.iter().filter(|answer| answer.is_ok()).count();
    let refused = answers
        .iter()
        .filter(|answer| **answer == Err(refusal))
        .count();
    assert_eq!(admitted + refused, answers.len(), "another refusal came");
    (admitted, refused)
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
    assert_eq!(ledger.prefix_bytes(prefix(1).base), MIB);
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
    assert_eq!(ledger.prefix_bytes(prefix(1).base), 0);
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
    assert_eq!(ledger.prefix_bytes(prefix(1).base), 0);
    // Releasing an unknown writer frees queue, slice and the unknown share.
    ledger.release(id(7), &queue(1), QueueKind::Stranger, MIB);
    assert_eq!(ledger.slice_bytes(QueueKind::Stranger), 0);
    assert_eq!(ledger.unknown_source_bytes(), 0);
}

// --- the levels of a native IPv6 source (ADR 0021 section 2.0, "IPv6 levels") ---

/// 256 KiB blobs written into a queue of their own each, from `sources`, as the source of
/// each; one answer per source.
fn one_blob_each(
    ledger: &mut Ledger,
    first_queue: u8,
    kind: QueueKind,
    sources: &[SourceKeys],
) -> Vec<Result<(), Refusal>> {
    let mut next_id = i64::from(first_queue) * 1_000;
    sources
        .iter()
        .zip(first_queue..)
        .map(|(source, queue_number)| {
            write(
                ledger,
                &mut next_id,
                &queue(queue_number),
                kind,
                *source,
                256 * KIB,
            )
        })
        .collect()
}

#[test]
fn forty_base_prefixes_of_one_site_drain_one_site_share_and_another_site_is_served() {
    let mut ledger = ledger(100);
    // A /48 holds 1 MiB: four of the forty blobs, whatever /56 they come from.
    let one_site: Vec<_> = (0..40).map(|subnet| native(0, 1, subnet)).collect();
    let answers = one_blob_each(&mut ledger, 1, QueueKind::Stranger, &one_site);
    assert_eq!(
        admitted_and_refused(&answers, Refusal::PrefixShareFull),
        (4, 36)
    );
    assert_eq!(ledger.prefix_bytes_at(one_site[0], Level::Site), MIB);
    assert_eq!(ledger.prefix_bytes_at(one_site[0], Level::Base), 256 * KIB);
    let other_site = one_blob_each(&mut ledger, 100, QueueKind::Stranger, &[native(0, 2, 0)]);
    assert_eq!(other_site, [Ok(())]);
}

#[test]
fn forty_sites_of_one_allocation_drain_one_allocation_share_and_another_is_served() {
    let mut ledger = ledger(1000);
    // Each of 40 sites asks for four blobs, the 1 MiB of its own /48: only the /32 refuses,
    // after the 4 MiB of sixteen blobs.
    let attempts: Vec<_> = (0..40)
        .flat_map(|site| (0..4).map(move |subnet| native(0, site, subnet)))
        .collect();
    let answers = one_blob_each(&mut ledger, 1, QueueKind::Stranger, &attempts);
    assert_eq!(
        admitted_and_refused(&answers, Refusal::PrefixShareFull),
        (16, 144)
    );
    assert_eq!(
        ledger.prefix_bytes_at(attempts[0], Level::Allocation),
        4 * MIB
    );
    let other_allocation = one_blob_each(&mut ledger, 200, QueueKind::Stranger, &[native(1, 0, 0)]);
    assert_eq!(other_allocation, [Ok(())]);
}

#[test]
fn forty_base_prefixes_of_one_site_drain_one_site_share_of_the_linking_reserve() {
    let mut ledger = ledger(100);
    let one_site: Vec<_> = (0..40).map(|subnet| native(0, 1, subnet)).collect();
    let answers = one_blob_each(&mut ledger, 1, QueueKind::Linking, &one_site);
    assert_eq!(
        admitted_and_refused(&answers, Refusal::PrefixShareFull),
        (4, 36)
    );
    assert_eq!(
        ledger.linking_prefix_bytes_at(one_site[0], Level::Site),
        MIB
    );
    let other_site = one_blob_each(&mut ledger, 100, QueueKind::Linking, &[native(0, 2, 0)]);
    assert_eq!(other_site, [Ok(())]);
}

#[test]
fn forty_sites_of_one_allocation_hold_at_most_half_of_the_linking_reserve() {
    let mut ledger = ledger(1000);
    // Each site asks for two blobs, far below its 1 MiB, and the 4 MiB that the /32 would
    // hold of the budget is above the 2 MiB it holds of the reserve: exactly eight of the
    // eighty blobs are admitted.
    let attempts: Vec<_> = (0..40)
        .flat_map(|site| (0..2).map(move |subnet| native(0, site, subnet)))
        .collect();
    let answers = one_blob_each(&mut ledger, 1, QueueKind::Linking, &attempts);
    assert_eq!(
        admitted_and_refused(&answers, Refusal::PrefixShareFull),
        (8, 72)
    );
    assert_eq!(
        ledger.linking_prefix_bytes_at(attempts[0], Level::Allocation),
        2 * MIB
    );
    let other_allocation = one_blob_each(&mut ledger, 200, QueueKind::Linking, &[native(1, 0, 0)]);
    assert_eq!(other_allocation, [Ok(())]);
}

#[test]
fn the_linking_reserve_fills_after_four_sites_in_two_allocations_and_not_before() {
    let mut ledger = ledger(1000);
    // Four sites in ONE allocation hold 2 MiB, the half the allocation may hold.
    let one_allocation: Vec<_> = (0..4)
        .flat_map(|site| (0..4).map(move |subnet| native(0, site, subnet)))
        .collect();
    let answers = one_blob_each(&mut ledger, 1, QueueKind::Linking, &one_allocation);
    assert_eq!(
        admitted_and_refused(&answers, Refusal::PrefixShareFull),
        (8, 8)
    );
    assert_eq!(ledger.slice_bytes(QueueKind::Linking), 2 * MIB);
    // Two sites of a second allocation take the other 2 MiB; the reserve is full.
    let second: Vec<_> = (0..2)
        .flat_map(|site| (0..4).map(move |subnet| native(1, site, subnet)))
        .collect();
    let answers = one_blob_each(&mut ledger, 50, QueueKind::Linking, &second);
    assert!(answers.iter().all(Result::is_ok));
    assert_eq!(ledger.slice_bytes(QueueKind::Linking), 4 * MIB);
    let third = one_blob_each(&mut ledger, 100, QueueKind::Linking, &[native(2, 0, 0)]);
    assert_eq!(third, [Err(Refusal::BudgetFull)]);
}

#[test]
fn a_source_with_one_level_is_charged_at_the_base_prefix_alone() {
    let mut ledger = ledger(100);
    let answers = one_blob_each(&mut ledger, 1, QueueKind::Stranger, &[prefix(1); 6]);
    assert_eq!(
        admitted_and_refused(&answers, Refusal::PrefixShareFull),
        (4, 2)
    );
    assert_eq!(ledger.prefix_bytes_at(prefix(1), Level::Base), MIB);
    assert_eq!(ledger.prefix_bytes_at(prefix(1), Level::Site), 0);
    assert_eq!(ledger.level_entries()[0], [1, 0, 0]);
}

#[test]
fn a_refusal_at_the_allocation_level_charges_no_table() {
    let mut ledger = ledger(1000);
    let fill: Vec<_> = (0..4)
        .flat_map(|site| (0..4).map(move |subnet| native(0, site, subnet)))
        .collect();
    let answers = one_blob_each(&mut ledger, 1, QueueKind::Stranger, &fill);
    assert!(answers.iter().all(Result::is_ok));
    let before = ledger.level_entries();
    assert_eq!(before, [[16, 4, 1], [0, 0, 0], [16, 16, 16]]);
    let fifth_site = native(0, 4, 0);
    let refused = one_blob_each(&mut ledger, 100, QueueKind::Stranger, &[fifth_site]);
    assert_eq!(refused, [Err(Refusal::PrefixShareFull)]);
    assert_eq!(ledger.level_entries(), before);
    assert_eq!(ledger.prefix_bytes_at(fifth_site, Level::Base), 0);
    assert_eq!(ledger.prefix_bytes_at(fifth_site, Level::Site), 0);
}

#[test]
fn a_release_gives_back_every_level_and_drops_the_empty_entries_of_each_table() {
    let mut ledger = ledger(100);
    let (first, sibling) = (native(0, 1, 0), native(0, 1, 1));
    ledger.record(id(1), &queue(1), QueueKind::Linking, first, 256 * KIB);
    ledger.record(id(2), &queue(1), QueueKind::Linking, sibling, 256 * KIB);
    assert_eq!(ledger.level_entries(), [[2, 1, 1], [2, 1, 1], [2, 1, 1]]);
    ledger.release(id(1), &queue(1), QueueKind::Linking, 256 * KIB);
    assert_eq!(ledger.level_entries(), [[1, 1, 1], [1, 1, 1], [1, 1, 1]]);
    assert_eq!(
        ledger.linking_prefix_bytes_at(sibling, Level::Allocation),
        256 * KIB
    );
    ledger.release(id(2), &queue(1), QueueKind::Linking, 256 * KIB);
    assert_eq!(ledger.level_entries(), [[0; 3]; 3]);
}

#[test]
fn no_group_table_holds_more_entries_than_the_base_table() {
    let mut ledger = ledger(1000);
    let mut next_id = 0;
    let mut held = Vec::new();
    for step in 0..120_u16 {
        let source = native(step % 3, step % 7, step);
        let kind = if step % 4 == 0 {
            QueueKind::Linking
        } else {
            QueueKind::Stranger
        };
        let queue_key = queue(u8::try_from(step % 50).unwrap());
        if write(
            &mut ledger,
            &mut next_id,
            &queue_key,
            kind,
            source,
            64 * KIB,
        )
        .is_ok()
        {
            held.push((id(next_id), queue_key, kind));
        }
        if step % 3 == 2 {
            let (blob, queue_key, kind) = held.remove(0);
            ledger.release(blob, &queue_key, kind, 64 * KIB);
        }
        for [base, site, allocation] in ledger.level_entries() {
            assert!(
                allocation <= site && site <= base,
                "{step}: {base} {site} {allocation}"
            );
        }
    }
}
