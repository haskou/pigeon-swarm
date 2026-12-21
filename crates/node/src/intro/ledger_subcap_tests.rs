// SPDX-License-Identifier: AGPL-3.0-only
//! The per-(source prefix, queue) sub-cap of the intro ledger (ADR 0021
//! section 2.7;): one prefix cannot fill a queue.

use super::{
    ledger::{Ledger, QueueKind, Refusal},
    ledger_tests::{
        KIB, MIB, admitted_and_refused, id, ledger, ledger_with_divisor, native, prefix, queue,
        write,
    },
};
use crate::connection_gate::{Level, SourceKeys};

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
    assert_eq!(
        ledger.prefix_queue_bytes(prefix(1).base, &queue(1)),
        256 * KIB
    );
    ledger.release(id(1), &queue(1), QueueKind::Stranger, 256 * KIB);
    assert_eq!(ledger.prefix_queue_bytes(prefix(1).base, &queue(1)), 0);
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
    assert_eq!(
        ledger.prefix_queue_bytes(prefix(1).base, &queue(1)),
        128 * KIB
    );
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
    assert_eq!(ledger.prefix_queue_bytes(prefix(1).base, &queue(1)), 0);
    assert_eq!(
        ledger.prefix_queue_bytes(prefix(1).base, &queue(2)),
        128 * KIB
    );
    assert_eq!(
        ledger.prefix_queue_bytes(prefix(2).base, &queue(1)),
        128 * KIB
    );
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
    assert_eq!(
        ledger.prefix_queue_bytes(prefix(1).base, &queue(1)),
        MIB / 2
    );
}

// --- the levels of a native IPv6 source (ADR 0021 section 2.0, "IPv6 levels") ---

/// One blob of `size` bytes into `queue(1)` from each of `sources`; one answer per source.
fn one_blob_each_into_one_queue(
    ledger: &mut Ledger,
    next_id: &mut i64,
    sources: &[SourceKeys],
    size: u64,
) -> Vec<Result<(), Refusal>> {
    sources
        .iter()
        .map(|source| {
            write(
                ledger,
                next_id,
                &queue(1),
                QueueKind::Stranger,
                *source,
                size,
            )
        })
        .collect()
}

#[test]
fn forty_base_prefixes_of_one_site_fill_one_site_sub_cap_of_a_queue_and_another_site_is_served() {
    let mut ids = 0;
    let mut ledger = ledger(100);
    // The /48 sub-cap is 256 KiB of the queue: four blobs of 64 KiB of the forty.
    let one_site: Vec<_> = (0..40).map(|subnet| native(0, 1, subnet)).collect();
    let answers = one_blob_each_into_one_queue(&mut ledger, &mut ids, &one_site, 64 * KIB);
    assert_eq!(
        admitted_and_refused(&answers, Refusal::PrefixQueueFull),
        (4, 36)
    );
    assert_eq!(
        ledger.prefix_queue_bytes_at(one_site[0], Level::Site, &queue(1)),
        256 * KIB
    );
    let other_site =
        one_blob_each_into_one_queue(&mut ledger, &mut ids, &[native(0, 2, 0)], 64 * KIB);
    assert_eq!(other_site, [Ok(())]);
}

#[test]
fn forty_sites_of_one_allocation_fill_half_of_a_queue_and_another_allocation_is_served() {
    let mut ids = 0;
    let mut ledger = ledger(100);
    // The /32 sub-cap is half of the 1 MiB queue, twice the sub-cap of a /48: eight blobs of
    // 64 KiB of the forty, each site far below its own 256 KiB.
    let one_allocation: Vec<_> = (0..40).map(|site| native(0, site, 0)).collect();
    let answers = one_blob_each_into_one_queue(&mut ledger, &mut ids, &one_allocation, 64 * KIB);
    assert_eq!(
        admitted_and_refused(&answers, Refusal::PrefixQueueFull),
        (8, 32)
    );
    assert_eq!(
        ledger.prefix_queue_bytes_at(one_allocation[0], Level::Allocation, &queue(1)),
        512 * KIB
    );
    let other_allocation =
        one_blob_each_into_one_queue(&mut ledger, &mut ids, &[native(1, 0, 0)], 64 * KIB);
    assert_eq!(other_allocation, [Ok(())]);
}

#[test]
fn the_blob_sub_cap_is_a_quarter_at_a_site_and_half_at_an_allocation() {
    let mut ids = 0;
    // Four blobs a queue and a divisor of 4: one blob at the base prefix and the /48, and two at
    // the /32 (half of the queue).
    let mut ledger = ledger(4);
    let one_site: Vec<_> = (0..40).map(|subnet| native(0, 1, subnet)).collect();
    let answers = one_blob_each_into_one_queue(&mut ledger, &mut ids, &one_site, KIB);
    assert_eq!(
        admitted_and_refused(&answers, Refusal::PrefixQueueFull),
        (1, 39)
    );
    let mut ledger = self::ledger(4);
    let one_allocation: Vec<_> = (0..40).map(|site| native(0, site, 0)).collect();
    let answers = one_blob_each_into_one_queue(&mut ledger, &mut ids, &one_allocation, KIB);
    assert_eq!(
        admitted_and_refused(&answers, Refusal::PrefixQueueFull),
        (2, 38)
    );
}

#[test]
fn a_refusal_in_a_queue_charges_no_table_and_a_release_drops_the_empty_entries() {
    let mut ids = 0;
    let mut ledger = ledger(100);
    let sites: Vec<_> = (0..2).map(|site| native(0, site, 0)).collect();
    let answers = one_blob_each_into_one_queue(&mut ledger, &mut ids, &sites, 256 * KIB);
    assert!(answers.iter().all(Result::is_ok));
    assert_eq!(ledger.level_entries()[2], [2, 2, 1]);
    // The /32 is at its 512 KiB of the queue: a third site is refused and adds no entry.
    let refused = one_blob_each_into_one_queue(&mut ledger, &mut ids, &[native(0, 2, 0)], KIB);
    assert_eq!(refused, [Err(Refusal::PrefixQueueFull)]);
    assert_eq!(ledger.level_entries()[2], [2, 2, 1]);
    ledger.release(id(1), &queue(1), QueueKind::Stranger, 256 * KIB);
    assert_eq!(ledger.level_entries()[2], [1, 1, 1]);
    ledger.release(id(1), &queue(1), QueueKind::Stranger, 256 * KIB);
    assert_eq!(
        ledger.level_entries()[2],
        [1, 1, 1],
        "a blob is released once"
    );
}

#[test]
fn the_tables_of_the_queues_hold_no_more_group_entries_than_base_entries() {
    let mut ledger = ledger(100);
    let mut next_id = 0;
    for step in 0..90_u16 {
        let source = native(step % 3, step % 5, step);
        let queue_key = queue(u8::try_from(step % 6).unwrap());
        let _ = write(
            &mut ledger,
            &mut next_id,
            &queue_key,
            QueueKind::Stranger,
            source,
            KIB,
        );
        let [base, site, allocation] = ledger.level_entries()[2];
        assert!(
            allocation <= site && site <= base,
            "{step}: {base} {site} {allocation}"
        );
    }
}
