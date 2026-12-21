// SPDX-License-Identifier: AGPL-3.0-only
//! What a restart does to the allowances of the intro ledger (ADR 0021
//! section 2.7, Q11;): the restored bytes are one unknown-source share, and
//! every allowance shrinks by it, by `cap - min(U, cap - 256 KiB)`.

use pigeon_proto::mailbox_v1::IntroQueueKey;

use super::{
    ledger::{Ledger, QueueKind, Refusal},
    ledger_tests::{
        KIB, MIB, admitted_and_refused, id, ledger, ledger_with_budget, ledger_with_divisor,
        native, prefix, queue, write,
    },
    store::IntroBlobId,
};
use crate::connection_gate::SourceKeys;

/// The identifier of the blob in queue `n` is this plus `n`, so that a blob
/// written before a restart keeps its identifier after it, as a row does.
const BLOB_ID_BASE: i64 = 10_000;

/// A stored blob as the disk keeps it: no writer.
struct Stored {
    id: IntroBlobId,
    queue: IntroQueueKey,
    size: u64,
}

/// What the ledger holds as the node starts: `fresh` restored with the blobs
/// of `stored`, exactly as `IntroService::new` does.
fn restart(mut fresh: Ledger, stored: &[Stored]) -> Ledger {
    for blob in stored {
        fresh.restore(blob.id, &blob.queue, QueueKind::Stranger, blob.size);
    }
    fresh
}

/// `count` blobs of `size` bytes, one in each of the queues `first..`.
fn blobs(first: u8, count: u8, size: u64) -> Vec<Stored> {
    (0..count)
        .map(|n| Stored {
            id: id(BLOB_ID_BASE + i64::from(first) + i64::from(n)),
            queue: queue(first + n),
            size,
        })
        .collect()
}

/// How many bytes `who` can still write in 256 KiB blobs, each into a queue of
/// its own that nothing else uses (so only the prefix share binds).
fn writable_through_fresh_queues(ledger: &mut Ledger, who: u32, first_queue: u8) -> u64 {
    let mut written = 0;
    for n in 0..100_u8 {
        let target = queue(first_queue + n);
        if ledger
            .admit(&target, QueueKind::Stranger, prefix(who), 256 * KIB)
            .is_err()
        {
            break;
        }
        ledger.record(
            id(BLOB_ID_BASE + i64::from(first_queue) + i64::from(n)),
            &target,
            QueueKind::Stranger,
            prefix(who),
            256 * KIB,
        );
        written += 256 * KIB;
    }
    written
}

#[test]
fn a_node_without_restored_blobs_gives_a_prefix_its_whole_share() {
    // The planted control of the tests below: the same writer, no restart.
    let mut ledger = ledger(100);
    assert_eq!(writable_through_fresh_queues(&mut ledger, 1, 100), MIB);
}

#[test]
fn a_restart_counts_the_restored_bytes_as_one_unknown_share() {
    let ledger = restart(ledger(100), &blobs(1, 4, 256 * KIB));
    assert_eq!(ledger.unknown_source_bytes(), MIB);
    assert_eq!(ledger.prefix_bytes(prefix(1).base), 0);
}

#[test]
fn a_restart_scales_every_prefix_allowance_down_by_the_unknown_share() {
    // 512 KiB restored: a share of 1 MiB leaves 512 KiB.
    let mut ledger = restart(ledger(100), &blobs(1, 2, 256 * KIB));
    assert_eq!(
        writable_through_fresh_queues(&mut ledger, 1, 100),
        512 * KIB
    );
    // Another prefix is scaled down alike.
    assert_eq!(
        writable_through_fresh_queues(&mut ledger, 2, 150),
        512 * KIB
    );
}

#[test]
fn the_allowance_never_falls_below_one_largest_blob() {
    // The restored bytes exceed the whole share: the clamp keeps 256 KiB.
    for restored in [3, 4, 10] {
        let mut ledger = restart(ledger(100), &blobs(1, restored, 256 * KIB));
        assert_eq!(
            writable_through_fresh_queues(&mut ledger, 1, 100),
            256 * KIB,
            "{restored} blobs restored"
        );
    }
}

#[test]
fn a_restored_share_that_is_huge_still_admits_one_largest_blob_and_refuses_a_second() {
    let mut ledger = restart(ledger(1000), &blobs(1, 100, 256 * KIB));
    assert_eq!(
        ledger.admit(&queue(200), QueueKind::Stranger, prefix(1), 256 * KIB),
        Ok(())
    );
    ledger.record(
        id(9_999),
        &queue(200),
        QueueKind::Stranger,
        prefix(1),
        256 * KIB,
    );
    assert_eq!(
        ledger.admit(&queue(201), QueueKind::Stranger, prefix(1), 16 * KIB),
        Err(Refusal::PrefixShareFull)
    );
}

#[test]
fn linking_writes_use_the_same_scaled_allowance() {
    // Divisor 2, so that the sub-cap (512 KiB) is above the allowance and the
    // share is what refuses.
    let ledger = restart(ledger_with_divisor(100, 2), &blobs(1, 4, 256 * KIB));
    // Allowance 256 KiB: a linking write of 256 KiB fits, one of 256 KiB + 1 not.
    assert_eq!(
        ledger.admit(&queue(100), QueueKind::Linking, prefix(1), 256 * KIB),
        Ok(())
    );
    assert_eq!(
        ledger.admit(&queue(100), QueueKind::Linking, prefix(1), 256 * KIB + 1),
        Err(Refusal::PrefixShareFull)
    );
}

#[test]
fn a_confirm_expiry_or_purge_of_a_restored_blob_drains_the_unknown_share() {
    let stored = blobs(1, 4, 256 * KIB);
    let mut ledger = restart(ledger(100), &stored);
    // Release is what the confirm, the expiry and every purge call.
    for blob in &stored[..2] {
        ledger.release(blob.id, &blob.queue, QueueKind::Stranger, blob.size);
    }
    assert_eq!(ledger.unknown_source_bytes(), 512 * KIB);
    assert_eq!(
        writable_through_fresh_queues(&mut ledger, 1, 100),
        512 * KIB
    );
    for blob in &stored[2..] {
        ledger.release(blob.id, &blob.queue, QueueKind::Stranger, blob.size);
    }
    assert_eq!(ledger.unknown_source_bytes(), 0);
    // The prefix already holds 512 KiB; the other half of the share is open.
    assert_eq!(
        writable_through_fresh_queues(&mut ledger, 1, 150),
        512 * KIB
    );
}

#[test]
fn a_release_of_a_blob_that_was_not_restored_does_not_drain_the_unknown_share() {
    let mut ledger = restart(ledger(100), &blobs(1, 4, 256 * KIB));
    ledger.release(id(500), &queue(1), QueueKind::Stranger, 256 * KIB);
    assert_eq!(ledger.unknown_source_bytes(), MIB);
}

#[test]
fn a_released_blob_is_drained_once() {
    let stored = blobs(1, 2, 256 * KIB);
    let mut ledger = restart(ledger(100), &stored);
    ledger.release(
        stored[0].id,
        &stored[0].queue,
        QueueKind::Stranger,
        256 * KIB,
    );
    ledger.release(
        stored[0].id,
        &stored[0].queue,
        QueueKind::Stranger,
        256 * KIB,
    );
    assert_eq!(ledger.unknown_source_bytes(), 256 * KIB);
}

#[test]
fn a_known_blob_released_does_not_drain_the_unknown_share() {
    let mut ledger = restart(ledger(100), &blobs(1, 4, 256 * KIB));
    ledger.record(
        id(900),
        &queue(50),
        QueueKind::Stranger,
        prefix(1),
        256 * KIB,
    );
    ledger.release(id(900), &queue(50), QueueKind::Stranger, 256 * KIB);
    assert_eq!(ledger.unknown_source_bytes(), MIB);
}

#[test]
fn the_sub_cap_of_one_queue_is_scaled_by_the_bytes_restored_in_that_queue() {
    // Divisor 2: the sub-cap is 512 KiB. 256 KiB restored in queue 1.
    let mut ledger = restart(ledger_with_divisor(100, 2), &blobs(1, 1, 256 * KIB));
    // Allowance in queue 1: 512 KiB - min(256 KiB, 256 KiB) = 256 KiB.
    ledger
        .admit(&queue(1), QueueKind::Stranger, prefix(1), 256 * KIB)
        .unwrap();
    ledger.record(
        id(900),
        &queue(1),
        QueueKind::Stranger,
        prefix(1),
        256 * KIB,
    );
    assert_eq!(
        ledger.admit(&queue(1), QueueKind::Stranger, prefix(1), 16 * KIB),
        Err(Refusal::PrefixQueueFull)
    );
    // Queue 2 has nothing restored: the whole 512 KiB sub-cap is open to the
    // same prefix.
    assert_eq!(
        ledger.admit(&queue(2), QueueKind::Stranger, prefix(1), 512 * KIB),
        Ok(())
    );
}

#[test]
fn the_sub_cap_of_a_queue_is_not_scaled_by_bytes_restored_in_another_queue() {
    let ledger = restart(ledger_with_divisor(100, 2), &blobs(1, 1, 256 * KIB));
    // Queue 5 holds nothing restored; the node-wide share (1 MiB - 256 KiB)
    // does not bind a single 512 KiB write either.
    assert_eq!(
        ledger.admit(&queue(5), QueueKind::Stranger, prefix(1), 512 * KIB),
        Ok(())
    );
}

#[test]
fn a_prefix_holds_at_most_the_cap_plus_256_kib_per_restart() {
    const SHARE: u64 = MIB;
    let mut stored: Vec<Stored> = Vec::new();
    for restarts in 0..=6_u64 {
        let mut ledger = restart(ledger(100), &stored);
        // The attacker writes as much as the node lets it, into queues no one
        // used before; then the node restarts and forgets who wrote it.
        let first_queue = u8::try_from(stored.len()).unwrap() + 1;
        let written = writable_through_fresh_queues(&mut ledger, 1, first_queue);
        let blobs_written = u8::try_from(written / (256 * KIB)).unwrap();
        stored.extend(blobs(first_queue, blobs_written, 256 * KIB));
        let held: u64 = stored.iter().map(|blob| blob.size).sum();
        assert_eq!(
            held,
            SHARE + restarts * 256 * KIB,
            "after {restarts} restarts"
        );
    }
}

/// What one prefix wrote into one queue in one run of the node.
struct Run {
    written: Vec<Stored>,
    refusal: Refusal,
}

/// The prefix `who` writes blobs of `size` bytes into queue `queue_number`
/// until the ledger refuses; `already_stored` blobs of the earlier runs keep
/// the identifiers distinct.
fn write_until_refused(
    ledger: &mut Ledger,
    who: u32,
    queue_number: u8,
    size: u64,
    already_stored: usize,
) -> Run {
    let target = queue(queue_number);
    let mut written = Vec::new();
    loop {
        match ledger.admit(&target, QueueKind::Stranger, prefix(who), size) {
            Ok(()) => {
                let blob_id =
                    id(BLOB_ID_BASE + i64::try_from(already_stored + written.len()).unwrap());
                ledger.record(blob_id, &target, QueueKind::Stranger, prefix(who), size);
                written.push(Stored {
                    id: blob_id,
                    queue: target,
                    size,
                });
            }
            Err(refusal) => return Run { written, refusal },
        }
    }
}

#[test]
fn at_the_default_divisor_one_prefix_fills_one_queue_in_three_restarts() {
    // ADR 0021 section 4, residual of the per-queue sub-cap: at the divisor 4
    // the sub-cap is the 256 KiB floor, so the scaling by the bytes restored
    // in the queue is inert and each restart gives the same prefix another 256
    // KiB there, until the queue is full after d - 1 = 3 restarts. 16 KiB
    // blobs show that the bound is not a bucket edge.
    let mut stored: Vec<Stored> = Vec::new();
    for restarts in 0..=3_u64 {
        let mut ledger = restart(ledger(100), &stored);
        let run = write_until_refused(&mut ledger, 1, 1, 16 * KIB, stored.len());
        stored.extend(run.written);
        let held: u64 = stored.iter().map(|blob| blob.size).sum();
        assert_eq!(
            held,
            MIB.min((restarts + 1) * 256 * KIB),
            "after {restarts} restarts"
        );
        // The next byte is refused: by the sub-cap while the queue has room,
        // by the queue cap once the prefix holds all of it.
        let expected = if restarts < 3 {
            Refusal::PrefixQueueFull
        } else {
            Refusal::QueueFull
        };
        assert_eq!(run.refusal, expected, "after {restarts} restarts");
        assert_eq!(
            ledger.admit(&queue(1), QueueKind::Stranger, prefix(1), 1),
            Err(expected),
            "after {restarts} restarts"
        );
    }
}

#[test]
fn after_three_restarts_the_queue_a_prefix_filled_refuses_every_other_prefix_too() {
    let mut stored: Vec<Stored> = Vec::new();
    for _ in 0..=3 {
        let mut ledger = restart(ledger(100), &stored);
        stored.extend(write_until_refused(&mut ledger, 1, 1, 256 * KIB, stored.len()).written);
    }
    let ledger = restart(ledger(100), &stored);
    assert_eq!(ledger.unknown_source_bytes(), MIB);
    assert_eq!(
        ledger.admit(&queue(1), QueueKind::Stranger, prefix(2), 1),
        Err(Refusal::QueueFull)
    );
}

#[test]
fn at_the_least_max_blobs_one_prefix_fills_one_queue_by_count_in_three_restarts() {
    // The blob dimension: with the divisor 4 the sub-cap is max_blobs / 4
    // blobs and the restored blobs do not scale it, so after R restarts the
    // prefix holds (R + 1) x max_blobs / 4 blobs. 16 KiB blobs keep the bytes
    // far below every cap, so the count alone binds.
    for max_blobs in [4_u32, 8, 40] {
        let per_run = usize::try_from(max_blobs / 4).unwrap();
        let mut stored: Vec<Stored> = Vec::new();
        for restarts in 0..=3_usize {
            let mut ledger = restart(ledger(max_blobs), &stored);
            let run = write_until_refused(&mut ledger, 1, 1, 16 * KIB, stored.len());
            assert_eq!(
                run.written.len(),
                per_run,
                "max_blobs {max_blobs}, run after {restarts} restarts"
            );
            stored.extend(run.written);
            assert_eq!(
                stored.len(),
                (restarts + 1) * per_run,
                "max_blobs {max_blobs}, after {restarts} restarts"
            );
            let expected = if restarts < 3 {
                Refusal::PrefixQueueFull
            } else {
                Refusal::QueueFull
            };
            assert_eq!(
                run.refusal, expected,
                "max_blobs {max_blobs}, after {restarts} restarts"
            );
        }
        assert_eq!(stored.len(), usize::try_from(max_blobs).unwrap());
    }
}

// --- the levels of a native IPv6 source (ADR 0021 section 2.0, "IPv6 levels") ---

/// 256 KiB blobs from `sources`, each into a queue of its own from `first_queue` on; how many
/// are admitted and how many are refused for the share.
fn one_blob_each(ledger: &mut Ledger, first_queue: u8, sources: &[SourceKeys]) -> (usize, usize) {
    let mut next_id = BLOB_ID_BASE * 10 + i64::from(first_queue);
    let answers: Vec<_> = sources
        .iter()
        .zip(first_queue..)
        .map(|(source, queue_number)| {
            write(
                ledger,
                &mut next_id,
                &queue(queue_number),
                QueueKind::Stranger,
                *source,
                256 * KIB,
            )
        })
        .collect();
    admitted_and_refused(&answers, Refusal::PrefixShareFull)
}

#[test]
fn a_restart_scales_the_site_share_down_by_the_unknown_share_to_one_largest_blob() {
    // The /48 allowance is 1 MiB - min(U, 768 KiB): forty /56 of one site take that much.
    let one_site: Vec<_> = (0..40).map(|subnet| native(0, 1, subnet)).collect();
    // (blobs restored, blobs admitted)
    for (restored, expected) in [(0, 4), (1, 3), (2, 2), (3, 1), (4, 1), (10, 1)] {
        let mut ledger = restart(ledger(100), &blobs(1, restored, 256 * KIB));
        assert_eq!(
            one_blob_each(&mut ledger, 100, &one_site),
            (expected, 40 - expected),
            "{restored} blobs restored"
        );
    }
}

#[test]
fn a_restart_scales_the_allocation_share_down_by_the_unknown_share_to_four_largest_blobs() {
    // The /32 allowance is 4 MiB - min(U, 3 MiB), and each of forty sites holds one blob, below
    // the /48 allowance of 256 KiB that U of 1 MiB leaves: only the /32 refuses.
    let one_allocation: Vec<_> = (0..40).map(|site| native(0, site, 0)).collect();
    // (blobs restored, blobs admitted)
    for (restored, expected) in [(0, 16), (4, 12), (8, 8), (12, 4), (16, 4), (40, 4)] {
        let mut ledger = restart(ledger(100), &blobs(1, restored, 256 * KIB));
        assert_eq!(
            one_blob_each(&mut ledger, 100, &one_allocation),
            (expected, 40 - expected),
            "{restored} blobs restored"
        );
    }
}

/// What `sources` can write in all, over `restarts` restarts of a node whose every earlier blob
/// is restored with no writer: the blobs of each run are `Stored` in the next.
fn written_over_restarts(sources: &[SourceKeys], restarts: u8) -> Vec<u64> {
    let mut stored = Vec::new();
    let mut totals = Vec::new();
    let mut written = 0;
    for run in 0..=restarts {
        let mut ledger = restart(ledger(100), &stored);
        let first_queue = 10 + 40 * run;
        let (admitted, _) = one_blob_each(&mut ledger, first_queue, sources);
        for n in 0..admitted {
            stored.push(Stored {
                id: id(BLOB_ID_BASE + i64::from(first_queue) + i64::try_from(n).unwrap()),
                queue: queue(first_queue + u8::try_from(n).unwrap()),
                size: 256 * KIB,
            });
        }
        written += admitted as u64 * 256 * KIB;
        totals.push(written);
    }
    totals
}

#[test]
fn a_site_holds_at_most_its_share_plus_one_floor_per_restart() {
    let one_site: Vec<_> = (0..40).map(|subnet| native(0, 1, subnet)).collect();
    assert_eq!(
        written_over_restarts(&one_site, 3),
        [MIB, MIB + 256 * KIB, MIB + 512 * KIB, MIB + 768 * KIB]
    );
}

#[test]
fn an_allocation_holds_at_most_its_share_plus_four_floors_per_restart() {
    let one_allocation: Vec<_> = (0..40).map(|site| native(0, site, 0)).collect();
    assert_eq!(
        written_over_restarts(&one_allocation, 3),
        [4 * MIB, 5 * MIB, 6 * MIB, 7 * MIB]
    );
}

/// `count` blobs of 256 KiB restored into `queue(1)`: the unknown share of that queue.
fn restored_into_one_queue(count: i64) -> Vec<Stored> {
    (0..count)
        .map(|n| Stored {
            id: id(BLOB_ID_BASE + n),
            queue: queue(1),
            size: 256 * KIB,
        })
        .collect()
}

/// 256 KiB blobs from `sources` into `queue(1)`: admitted and refused for its sub-cap.
fn into_the_restored_queue(ledger: &mut Ledger, sources: &[SourceKeys]) -> (usize, usize) {
    let mut next_id = BLOB_ID_BASE * 10;
    let answers: Vec<_> = sources
        .iter()
        .map(|source| {
            write(
                ledger,
                &mut next_id,
                &queue(1),
                QueueKind::Stranger,
                *source,
                256 * KIB,
            )
        })
        .collect();
    admitted_and_refused(&answers, Refusal::PrefixQueueFull)
}

/// A budget of 512 MiB: a queue holds 8 MiB, the sub-cap is 2 MiB at a site and 4 MiB at an
/// allocation, and the floor of the sub-cap is 256 KiB at a site and 1 MiB at an allocation.
fn roomy_ledger() -> Ledger {
    ledger_with_budget(512 * MIB, 100, 4)
}

#[test]
fn a_restart_scales_the_sub_cap_of_a_base_prefix_down_by_the_unknown_share_of_the_queue() {
    // 2 MiB - min(1 MiB, 1.75 MiB): one base prefix holds 1 MiB of the queue.
    let mut ledger = restart(roomy_ledger(), &restored_into_one_queue(4));
    assert_eq!(
        into_the_restored_queue(&mut ledger, &[prefix(1); 8]),
        (4, 4)
    );
}

#[test]
fn a_restart_scales_the_sub_cap_of_a_site_down_by_the_unknown_share_of_the_queue() {
    let one_site: Vec<_> = (0..40).map(|subnet| native(0, 1, subnet)).collect();
    // (blobs restored, blobs admitted): 2 MiB - min(U, 1.75 MiB), from 256 KiB blobs.
    for (restored, expected) in [(0, 8), (4, 4), (7, 1), (8, 1), (20, 1)] {
        let mut ledger = restart(roomy_ledger(), &restored_into_one_queue(restored));
        assert_eq!(
            into_the_restored_queue(&mut ledger, &one_site),
            (expected, 40 - expected),
            "{restored} blobs restored"
        );
    }
}

#[test]
fn a_restart_scales_the_sub_cap_of_an_allocation_down_by_the_unknown_share_of_the_queue() {
    let one_allocation: Vec<_> = (0..40).map(|site| native(0, site, 0)).collect();
    // 4 MiB - min(U, 3 MiB), and each site holds one blob, below its own allowance.
    for (restored, expected) in [(0, 16), (4, 12), (12, 4), (13, 4), (20, 4)] {
        let mut ledger = restart(roomy_ledger(), &restored_into_one_queue(restored));
        assert_eq!(
            into_the_restored_queue(&mut ledger, &one_allocation),
            (expected, 40 - expected),
            "{restored} blobs restored"
        );
    }
}
